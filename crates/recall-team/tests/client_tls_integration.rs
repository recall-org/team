use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdTcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db_pool};
use recall_team_server::router::build_router;
use recall_team_server::shutdown::build_admin_tls_config;
use recall_team_server::state::AppState;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use team_proto::api::{CreateGroupRequest, InviteUserRequest, Role, Visibility};
use tempfile::tempdir;
use tokio::net::TcpListener;
use uuid::Uuid;

fn client_bin() -> &'static str {
    env!("CARGO_BIN_EXE_recall-team")
}

fn test_db_url() -> Option<String> {
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ if std::env::var("CI").is_ok() => panic!("TEST_DATABASE_URL must be set in CI"),
        _ => None,
    }
}

fn run_openssl(args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .expect("run openssl");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

struct TestPki {
    ca_crt: PathBuf,
    wrong_ca_crt: PathBuf,
    srv_crt: PathBuf,
    srv_key: PathBuf,
}

fn generate_test_pki(dir: &Path) -> TestPki {
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let wrong_ca_key = dir.join("wrong_ca.key");
    let wrong_ca_crt = dir.join("wrong_ca.crt");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_crt = dir.join("srv.crt");
    let ext_file = dir.join("srv.ext");

    fs::write(
        &ext_file,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
    )
    .unwrap();

    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "2",
        "-subj",
        "/CN=Recall Test Corp CA",
        "-keyout",
        &ca_key.to_string_lossy(),
        "-out",
        &ca_crt.to_string_lossy(),
    ]);
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "2",
        "-subj",
        "/CN=Recall Wrong Corp CA",
        "-keyout",
        &wrong_ca_key.to_string_lossy(),
        "-out",
        &wrong_ca_crt.to_string_lossy(),
    ]);
    run_openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        &srv_key.to_string_lossy(),
        "-out",
        &srv_csr.to_string_lossy(),
        "-subj",
        "/CN=127.0.0.1",
    ]);
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        &srv_csr.to_string_lossy(),
        "-CA",
        &ca_crt.to_string_lossy(),
        "-CAkey",
        &ca_key.to_string_lossy(),
        "-CAcreateserial",
        "-out",
        &srv_crt.to_string_lossy(),
        "-days",
        "2",
        "-extfile",
        &ext_file.to_string_lossy(),
    ]);

    TestPki {
        ca_crt,
        wrong_ca_crt,
        srv_crt,
        srv_key,
    }
}

struct TlsProxyGuard {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
}

impl Drop for TlsProxyGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
    }
}

fn spawn_tls_proxy(backend: SocketAddr, srv_crt: &Path, srv_key: &Path) -> TlsProxyGuard {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(srv_crt)
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_file(srv_key).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let Ok(client_tcp) = incoming else {
                break;
            };
            let cfg = Arc::clone(&tls_cfg);
            std::thread::spawn(move || {
                let _ = client_tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = client_tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let Ok(conn) = ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls_stream = StreamOwned::new(conn, client_tcp);
                let mut tmp = [0u8; 4096];
                let mut req_buf = Vec::new();
                let hdr_end = loop {
                    match tls_stream.read(&mut tmp) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            req_buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        }
                    }
                };
                let header_str = String::from_utf8_lossy(&req_buf[..hdr_end]).into_owned();
                let content_len: usize = header_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                let total = hdr_end.saturating_add(content_len);
                while req_buf.len() < total {
                    match tls_stream.read(&mut tmp) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req_buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let Ok(mut upstream) = TcpStream::connect(backend) else {
                    return;
                };
                let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut fwd = String::with_capacity(req_buf.len() + 24);
                for (idx, line) in header_str.split("\r\n").enumerate() {
                    if line.is_empty() {
                        break;
                    }
                    if idx > 0
                        && line
                            .split_once(':')
                            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("connection"))
                    {
                        continue;
                    }
                    fwd.push_str(line);
                    fwd.push_str("\r\n");
                }
                fwd.push_str("Connection: close\r\n\r\n");
                let mut fwd_bytes = fwd.into_bytes();
                fwd_bytes.extend_from_slice(&req_buf[hdr_end..total]);
                if upstream.write_all(&fwd_bytes).is_err() {
                    return;
                }
                let mut resp_buf = Vec::new();
                if upstream.read_to_end(&mut resp_buf).is_err() {
                    return;
                }
                if tls_stream.write_all(&resp_buf).is_err() || tls_stream.flush().is_err() {
                    return;
                }
                tls_stream.conn.send_close_notify();
                let _ = tls_stream.flush();
            });
        }
    });

    TlsProxyGuard { addr, stop }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_and_admin_cli_enforce_os_trust_store_and_pinned_ca_over_https() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let dir = tempdir().unwrap();
    let pki = generate_test_pki(dir.path());
    let home = dir.path().join("home");
    let cfg_dir = dir.path().join("cfg");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();

    let schema = format!("tlscli_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let db = pool.get().await.unwrap();
        provision_owner_db(&db, "Acme TLS Client", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    let proxy = spawn_tls_proxy(http_addr, &pki.srv_crt, &pki.srv_key);
    let https_ip_url = format!("https://127.0.0.1:{}", proxy.addr.port());
    let https_localhost_url = format!("https://localhost:{}", proxy.addr.port());

    let state = AppState::with_options(
        pool,
        kms,
        Duration::from_secs(300),
        None,
        Some(https_ip_url.clone()),
    )
    .unwrap();
    let app = build_router(state);
    let srv_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let admin_untrusted = tokio::task::spawn_blocking({
        let url = format!("{https_ip_url}/v1/admin/groups");
        let tok = owner.admin_token.clone();
        move || {
            let tls = build_admin_tls_config(None).unwrap();
            let agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                .tls_config(tls)
                .build()
                .new_agent();
            agent
                .post(&url)
                .header("Authorization", &format!("Bearer {tok}"))
                .send_json(&CreateGroupRequest {
                    host_prefix: "github.com/acme".into(),
                    visibility: Visibility::Private,
                    maintainer_only_create: false,
                })
                .is_ok()
        }
    })
    .await
    .unwrap();
    assert!(
        !admin_untrusted,
        "default OS verifier must reject untrusted ephemeral CA"
    );

    let admin_wrong_ca = tokio::task::spawn_blocking({
        let url = format!("{https_ip_url}/v1/admin/groups");
        let tok = owner.admin_token.clone();
        let wrong_ca = pki.wrong_ca_crt.clone();
        move || {
            let tls = build_admin_tls_config(Some(&wrong_ca)).unwrap();
            let agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                .tls_config(tls)
                .build()
                .new_agent();
            agent
                .post(&url)
                .header("Authorization", &format!("Bearer {tok}"))
                .send_json(&CreateGroupRequest {
                    host_prefix: "github.com/acme".into(),
                    visibility: Visibility::Private,
                    maintainer_only_create: false,
                })
                .is_ok()
        }
    })
    .await
    .unwrap();
    assert!(!admin_wrong_ca, "wrong CA bundle must be rejected");

    let admin_wrong_host = tokio::task::spawn_blocking({
        let url = format!("{https_localhost_url}/v1/admin/groups");
        let tok = owner.admin_token.clone();
        let ca = pki.ca_crt.clone();
        move || {
            let tls = build_admin_tls_config(Some(&ca)).unwrap();
            let agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                .tls_config(tls)
                .build()
                .new_agent();
            agent
                .post(&url)
                .header("Authorization", &format!("Bearer {tok}"))
                .send_json(&CreateGroupRequest {
                    host_prefix: "github.com/acme".into(),
                    visibility: Visibility::Private,
                    maintainer_only_create: false,
                })
                .is_ok()
        }
    })
    .await
    .unwrap();
    assert!(
        !admin_wrong_host,
        "hostname mismatch against IP-only SAN must be rejected"
    );

    let invite_code = tokio::task::spawn_blocking({
        let group_url = format!("{https_ip_url}/v1/admin/groups");
        let invite_url = format!("{https_ip_url}/v1/admin/invites");
        let tok = owner.admin_token.clone();
        let ca = pki.ca_crt.clone();
        move || {
            let tls = build_admin_tls_config(Some(&ca)).unwrap();
            let agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(10)))
                .tls_config(tls)
                .build()
                .new_agent();
            let grp_resp = agent
                .post(&group_url)
                .header("Authorization", &format!("Bearer {tok}"))
                .send_json(&CreateGroupRequest {
                    host_prefix: "github.com/acme".into(),
                    visibility: Visibility::Private,
                    maintainer_only_create: false,
                })
                .unwrap();
            assert_eq!(grp_resp.status().as_u16(), 200);
            let mut inv_resp = agent
                .post(&invite_url)
                .header("Authorization", &format!("Bearer {tok}"))
                .send_json(&InviteUserRequest {
                    email: "dev@acme.io".into(),
                    tenant_role: None,
                    group_prefix: Some("github.com/acme".into()),
                    group_role: Some(Role::Developer),
                    ttl_hours: Some(24),
                })
                .unwrap();
            assert_eq!(inv_resp.status().as_u16(), 200);
            let body = inv_resp.body_mut().read_to_string().unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
            parsed["invite_code"].as_str().unwrap().to_string()
        }
    })
    .await
    .unwrap();

    let login_untrusted = Command::new(client_bin())
        .args(["login", "--server", &https_ip_url, "--invite", &invite_code])
        .env("HOME", &home)
        .env("RECALL_CONFIG_DIR", &cfg_dir)
        .env("RECALL_TEAM_NO_KEYCHAIN", "1")
        .env_remove("RECALL_TEAM_CA_CERT")
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .output()
        .unwrap();
    assert!(
        !login_untrusted.status.success(),
        "client login must reject untrusted ephemeral CA under PlatformVerifier"
    );

    let login_wrong_ca = Command::new(client_bin())
        .args(["login", "--server", &https_ip_url, "--invite", &invite_code])
        .env("HOME", &home)
        .env("RECALL_CONFIG_DIR", &cfg_dir)
        .env("RECALL_TEAM_NO_KEYCHAIN", "1")
        .env("RECALL_TEAM_CA_CERT", &pki.wrong_ca_crt)
        .output()
        .unwrap();
    assert!(
        !login_wrong_ca.status.success(),
        "client login must reject wrong CA bundle"
    );

    let login_ok = Command::new(client_bin())
        .args(["login", "--server", &https_ip_url, "--invite", &invite_code])
        .env("HOME", &home)
        .env("RECALL_CONFIG_DIR", &cfg_dir)
        .env("RECALL_TEAM_NO_KEYCHAIN", "1")
        .env("RECALL_TEAM_CA_CERT", &pki.ca_crt)
        .output()
        .unwrap();
    assert!(
        login_ok.status.success(),
        "client login over HTTPS failed: {}",
        String::from_utf8_lossy(&login_ok.stderr)
    );

    let status_ok = Command::new(client_bin())
        .args(["status"])
        .env("HOME", &home)
        .env("RECALL_CONFIG_DIR", &cfg_dir)
        .env("RECALL_TEAM_NO_KEYCHAIN", "1")
        .env("RECALL_TEAM_CA_CERT", &pki.ca_crt)
        .output()
        .unwrap();
    assert!(
        status_ok.status.success(),
        "client status over HTTPS failed: {}",
        String::from_utf8_lossy(&status_ok.stderr)
    );

    let daemon_dry = Command::new(client_bin())
        .args(["daemon", "install", "--dry-run"])
        .env("HOME", &home)
        .env("RECALL_CONFIG_DIR", &cfg_dir)
        .env("RECALL_TEAM_CA_CERT", &pki.ca_crt)
        .output()
        .unwrap();
    assert!(daemon_dry.status.success());
    let unit_text = String::from_utf8_lossy(&daemon_dry.stdout);
    assert!(unit_text.contains("RECALL_TEAM_CA_CERT"));
    assert!(unit_text.contains(&pki.ca_crt.to_string_lossy().to_string()));

    #[cfg(target_os = "linux")]
    {
        let status_os_store = Command::new(client_bin())
            .args(["status"])
            .env("HOME", &home)
            .env("RECALL_CONFIG_DIR", &cfg_dir)
            .env("RECALL_TEAM_NO_KEYCHAIN", "1")
            .env("SSL_CERT_FILE", &pki.ca_crt)
            .env_remove("RECALL_TEAM_CA_CERT")
            .output()
            .unwrap();
        assert!(
            status_os_store.status.success(),
            "Linux PlatformVerifier must load SSL_CERT_FILE without RECALL_TEAM_CA_CERT: {}",
            String::from_utf8_lossy(&status_os_store.stderr)
        );
    }

    srv_handle.abort();
}
