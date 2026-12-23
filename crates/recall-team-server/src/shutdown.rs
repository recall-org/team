use std::ffi::OsString;
use std::fs;
use std::future::{Future, IntoFuture};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem};

use crate::router::build_router;
use crate::state::{AppState, KEY_EPOCH_CHANNEL};

pub const DEFAULT_SHUTDOWN_TIMEOUT_SECS: u64 = 25;
pub const MIN_SHUTDOWN_TIMEOUT_SECS: u64 = 1;
pub const MAX_SHUTDOWN_TIMEOUT_SECS: u64 = 300;
pub const ADMIN_HTTP_CA_CERT_ENV: &str = "RECALL_TEAM_CA_CERT";
const MIN_DRAIN_TIMEOUT: Duration = Duration::from_millis(50);

pub fn resolve_ca_cert_env_from(raw: Option<OsString>) -> Option<PathBuf> {
    let raw = raw?;
    match raw.to_str() {
        Some(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed))
            }
        }
        None => {
            if raw.is_empty() {
                None
            } else {
                Some(PathBuf::from(raw))
            }
        }
    }
}

pub fn load_pem_certificates(path: &Path) -> Result<Vec<Certificate<'static>>> {
    let pem_bytes = fs::read(path)
        .with_context(|| format!("read CA certificate bundle '{}'", path.display()))?;
    let mut certs = Vec::new();
    for item in parse_pem(&pem_bytes) {
        let item =
            item.map_err(|err| anyhow::anyhow!("invalid PEM data in '{}': {err}", path.display()))?;
        if let PemItem::Certificate(cert) = item {
            certs.push(cert.to_owned());
        }
    }
    if certs.is_empty() {
        bail!("no X.509 certificates found in '{}'", path.display());
    }
    Ok(certs)
}

pub fn build_admin_tls_config(ca_cert_path: Option<&Path>) -> Result<TlsConfig> {
    match ca_cert_path {
        None => Ok(TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .build()),
        Some(path) => {
            let certs = load_pem_certificates(path)?;
            let roots = RootCerts::new_with_certs(&certs);
            Ok(TlsConfig::builder().root_certs(roots).build())
        }
    }
}

pub fn build_admin_http_agent(timeout: Duration) -> Result<ureq::Agent> {
    let ca_path = resolve_ca_cert_env_from(std::env::var_os(ADMIN_HTTP_CA_CERT_ENV));
    let tls = build_admin_tls_config(ca_path.as_deref())?;
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .tls_config(tls)
        .build()
        .new_agent())
}

pub async fn wait_for_shutdown_rx(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
}

pub async fn wait_for_os_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = sigterm.recv() => {
                        tracing::info!("recall-team-server received SIGTERM; starting graceful shutdown");
                    }
                    res = tokio::signal::ctrl_c() => {
                        match res {
                            Ok(()) => {
                                tracing::info!("recall-team-server received SIGINT; starting graceful shutdown");
                            }
                            Err(err) => {
                                tracing::error!(error = %err, "ctrl_c signal listener error");
                            }
                        }
                    }
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "SIGTERM handler install error; falling back to SIGINT");
                if let Err(ctrl_err) = tokio::signal::ctrl_c().await {
                    tracing::error!(error = %ctrl_err, "ctrl_c signal listener error");
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        match tokio::signal::ctrl_c().await {
            Ok(()) => {
                tracing::info!("recall-team-server received SIGINT; starting graceful shutdown");
            }
            Err(err) => {
                tracing::error!(error = %err, "ctrl_c signal listener error");
            }
        }
    }
}

pub fn spawn_key_epoch_listener(state: &Arc<AppState>) {
    let weak = Arc::downgrade(state);
    let tls = Arc::clone(state.db.tls_config());
    let mut stop_rx = state.subscribe_shutdown();
    let handle = tokio::spawn(async move {
        let mut backoff_secs = 1u64;
        let mut connected_once = false;
        loop {
            let Some(strong) = weak.upgrade() else {
                break;
            };
            if strong.is_shutting_down() {
                break;
            }
            drop(strong);

            let connect_res = tokio::select! {
                res = tls.connect_notification_stream() => res,
                () = wait_for_shutdown_rx(&mut stop_rx) => break,
            };
            match connect_res {
                Ok((client, mut rx, conn_task)) => {
                    let listen_sql = format!("LISTEN {KEY_EPOCH_CHANNEL}");
                    let listen_res = tokio::select! {
                        res = client.batch_execute(&listen_sql) => res,
                        () = wait_for_shutdown_rx(&mut stop_rx) => {
                            drop(client);
                            conn_task.abort();
                            break;
                        }
                    };
                    if let Err(err) = listen_res {
                        tracing::warn!(channel = KEY_EPOCH_CHANNEL, error = %err, "postgres LISTEN failed");
                        drop(client);
                        conn_task.abort();
                    } else {
                        backoff_secs = 1;
                        if connected_once
                            && let Some(state) = weak.upgrade()
                            && let Ok(mut cache) = state.dek_cache.lock()
                        {
                            cache.flush_keys();
                        }
                        connected_once = true;
                        loop {
                            tokio::select! {
                                () = wait_for_shutdown_rx(&mut stop_rx) => {
                                    drop(client);
                                    conn_task.abort();
                                    return;
                                }
                                msg = tokio::time::timeout(Duration::from_secs(5), rx.recv()) => {
                                    match msg {
                                        Ok(Some(tenant_id)) => {
                                            let Some(state) = weak.upgrade() else {
                                                drop(client);
                                                conn_task.abort();
                                                return;
                                            };
                                            if state.is_shutting_down() {
                                                drop(client);
                                                conn_task.abort();
                                                return;
                                            }
                                            if !tenant_id.is_empty() {
                                                state.flush_tenant_deks(&tenant_id);
                                            }
                                        }
                                        Ok(None) => break,
                                        Err(_) => {
                                            let Some(state) = weak.upgrade() else {
                                                drop(client);
                                                conn_task.abort();
                                                return;
                                            };
                                            if state.is_shutting_down() {
                                                drop(client);
                                                conn_task.abort();
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        drop(client);
                        let _ = conn_task.await;
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "postgres key_epoch listener connect error");
                }
            }
            if weak.upgrade().is_none_or(|s| s.is_shutting_down()) {
                break;
            }
            tokio::select! {
                () = wait_for_shutdown_rx(&mut stop_rx) => break,
                () = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
            }
            backoff_secs = (backoff_secs * 2).min(5);
        }
    });
    state.register_bg_task(handle);
}

pub async fn serve_with_graceful_shutdown<F>(
    listener: TcpListener,
    state: Arc<AppState>,
    drain_timeout: Duration,
    shutdown_signal: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    let drain_timeout = drain_timeout.max(MIN_DRAIN_TIMEOUT);
    let app = build_router(Arc::clone(&state));
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let mut serve_fut = Box::pin(
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = stop_rx.await;
            })
            .into_future(),
    );

    let drain_deadline = tokio::select! {
        res = &mut serve_fut => {
            res.context("serve http")?;
            state.initiate_shutdown();
            Instant::now() + drain_timeout
        }
        () = shutdown_signal => {
            let deadline = Instant::now() + drain_timeout;
            state.initiate_shutdown();
            let _ = stop_tx.send(());
            match tokio::time::timeout_at(deadline, &mut serve_fut).await {
                Ok(res) => {
                    res.context("serve http during graceful drain")?;
                }
                Err(_) => {
                    tracing::warn!(
                        drain_timeout_ms = drain_timeout.as_millis() as u64,
                        "graceful HTTP drain timed out; closing remaining connections"
                    );
                }
            }
            deadline
        }
    };
    drop(serve_fut);
    state.drain_bg_tasks_until(drain_deadline).await;
    state.flush_all_deks();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_tls_config_defaults_to_platform_verifier_and_rejects_missing_ca() {
        let tls = build_admin_tls_config(None).unwrap();
        assert!(matches!(tls.root_certs(), RootCerts::PlatformVerifier));
        assert!(!tls.disable_verification());
        assert!(build_admin_tls_config(Some(Path::new("/nonexistent/recall-ca.pem"))).is_err());
    }
}
