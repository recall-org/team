use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{Result, bail};
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use team_proto::api::{ApiErrorBody, PiiPatternRule, ProjectSummary, Role, Visibility};
use team_proto::remote::normalize_remote;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::crypto::LocalEnvelopeKms;
use crate::db::{DB_POOL_ACQUIRE_TIMEOUT_MSG, DbPool};
use crate::forge::GitHubApp;
use crate::kms::{MAX_DEK_CACHE_ENTRIES, RamDekCache, SystemClock};

pub const KEY_EPOCH_CHANNEL: &str = "recall_team_key_epoch";
pub const WEB_COOKIE_NAME: &str = "recall_team_session";

pub struct AppState {
    pub db: DbPool,
    pub kms: Arc<LocalEnvelopeKms>,
    pub dek_cache: StdMutex<RamDekCache<SystemClock>>,
    tenant_epochs: StdMutex<HashMap<String, i64>>,
    pub large_ingest_permits: Arc<Semaphore>,
    pub compaction_permits: Arc<Semaphore>,
    pub allow_v2_chunks: bool,
    pub lineage_notify: Arc<Notify>,
    pub lineage_worker_started: AtomicBool,
    pub webhook_inline_budget_ms: Option<u64>,
    pub default_github_app: Option<Arc<GitHubApp>>,
    pub public_base_url: Option<String>,
    pub ui_base_url: Option<String>,
    pub cors_origins: Vec<axum::http::HeaderValue>,
    pub request_timeout: Duration,
    pub ingest_timeout: Duration,
    shutting_down: AtomicBool,
    shutdown_tx: watch::Sender<bool>,
    bg_tasks: StdMutex<Vec<JoinHandle<()>>>,
}

impl AppState {
    pub fn new(db: DbPool, kms: Arc<LocalEnvelopeKms>, dek_ttl: Duration) -> Result<Arc<Self>> {
        Self::with_options(db, kms, dek_ttl, None, None)
    }

    pub fn with_options(
        db: DbPool,
        kms: Arc<LocalEnvelopeKms>,
        dek_ttl: Duration,
        default_github_app: Option<Arc<GitHubApp>>,
        public_base_url: Option<String>,
    ) -> Result<Arc<Self>> {
        let ui_base_url = std::env::var("RECALL_TEAM_UI_BASE_URL").ok();
        let cors_origins = crate::observability::parse_cors_origins(
            std::env::var("RECALL_TEAM_CORS_ORIGINS").ok().as_deref(),
        );
        let request_timeout = crate::observability::request_timeout_from_env();
        let ingest_timeout = crate::observability::ingest_timeout_from_env();
        Self::with_full_options(
            db,
            kms,
            dek_ttl,
            default_github_app,
            public_base_url,
            ui_base_url,
            cors_origins,
            request_timeout,
            ingest_timeout,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_full_options(
        db: DbPool,
        kms: Arc<LocalEnvelopeKms>,
        dek_ttl: Duration,
        default_github_app: Option<Arc<GitHubApp>>,
        public_base_url: Option<String>,
        ui_base_url: Option<String>,
        cors_origins: Vec<axum::http::HeaderValue>,
        request_timeout: Duration,
        ingest_timeout: Duration,
    ) -> Result<Arc<Self>> {
        let cache = RamDekCache::new(SystemClock::new(), dek_ttl)?;
        let normalized_base = public_base_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        let normalized_ui_base = ui_base_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        let allow_v2_chunks = std::env::var("RECALL_TEAM_INGEST_V2_CHUNKS")
            .ok()
            .map(|v| {
                !matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "0" | "false" | "no" | "off"
                )
            })
            .unwrap_or(true);
        let (shutdown_tx, _) = watch::channel(false);
        Ok(Arc::new(Self {
            db,
            kms,
            dek_cache: StdMutex::new(cache),
            tenant_epochs: StdMutex::new(HashMap::new()),
            large_ingest_permits: Arc::new(Semaphore::new(4)),
            compaction_permits: Arc::new(Semaphore::new(4)),
            allow_v2_chunks,
            lineage_notify: Arc::new(Notify::new()),
            lineage_worker_started: AtomicBool::new(false),
            webhook_inline_budget_ms: None,
            default_github_app,
            public_base_url: normalized_base,
            ui_base_url: normalized_ui_base,
            cors_origins,
            request_timeout,
            ingest_timeout,
            shutting_down: AtomicBool::new(false),
            shutdown_tx,
            bg_tasks: StdMutex::new(Vec::new()),
        }))
    }

    pub fn effective_ui_base_url(&self) -> Option<&str> {
        self.ui_base_url
            .as_deref()
            .or(self.public_base_url.as_deref())
    }

    pub fn session_web_url(&self, project_id: &str, session_id: &str) -> String {
        match self.effective_ui_base_url() {
            Some(base) => format!("{base}/sessions/{project_id}/{session_id}"),
            None => format!("/sessions/{project_id}/{session_id}"),
        }
    }

    pub fn uses_https(&self) -> bool {
        self.effective_ui_base_url()
            .is_some_and(|u| u.starts_with("https://"))
            || self
                .public_base_url
                .as_deref()
                .is_some_and(|u| u.starts_with("https://"))
    }

    pub fn unwrap_project_dek(
        &self,
        tenant_id: &str,
        tenant_kms_revoked: bool,
        project_id: &str,
        wrapped_dek: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>> {
        self.unwrap_project_dek_epoch(tenant_id, tenant_kms_revoked, 0, project_id, wrapped_dek)
    }

    pub fn unwrap_project_dek_epoch(
        &self,
        tenant_id: &str,
        tenant_kms_revoked: bool,
        key_epoch: i64,
        project_id: &str,
        wrapped_dek: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>> {
        if tenant_kms_revoked {
            bail!("tenant kms grant revoked");
        }
        let mut cache = self
            .dek_cache
            .lock()
            .map_err(|_| anyhow::anyhow!("dek cache lock poisoned"))?;
        {
            let mut epochs = self
                .tenant_epochs
                .lock()
                .map_err(|_| anyhow::anyhow!("tenant epochs lock poisoned"))?;
            if let Some(&prev) = epochs.get(tenant_id) {
                if key_epoch > prev {
                    cache.flush_prefix(&format!("{tenant_id}:"));
                    epochs.insert(tenant_id.to_string(), key_epoch);
                }
            } else {
                if epochs.len() >= MAX_DEK_CACHE_ENTRIES {
                    epochs.clear();
                    cache.flush_keys();
                }
                epochs.insert(tenant_id.to_string(), key_epoch);
            }
        }
        let cache_key = format!("{tenant_id}:{key_epoch}:{project_id}");
        let dek = cache.get_or_unwrap(&cache_key, wrapped_dek, self.kms.as_ref())?;
        Ok(Zeroizing::new(dek))
    }

    pub fn flush_tenant_deks(&self, tenant_id: &str) {
        let prefix = format!("{tenant_id}:");
        if let Ok(mut cache) = self.dek_cache.lock() {
            cache.flush_prefix(&prefix);
        }
    }

    pub fn flush_all_deks(&self) {
        if let Ok(mut cache) = self.dek_cache.lock() {
            cache.flush_keys();
        }
        if let Ok(mut epochs) = self.tenant_epochs.lock() {
            epochs.clear();
        }
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub fn initiate_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        self.lineage_notify.notify_waiters();
    }

    pub fn register_bg_task(&self, handle: JoinHandle<()>) {
        if let Ok(mut tasks) = self.bg_tasks.lock() {
            tasks.retain(|h| !h.is_finished());
            tasks.push(handle);
        }
    }

    pub async fn drain_bg_tasks_until(&self, deadline: Instant) {
        let handles = match self.bg_tasks.lock() {
            Ok(mut tasks) => std::mem::take(&mut *tasks),
            Err(_) => Vec::new(),
        };
        for mut handle in handles {
            if handle.is_finished() {
                let _ = handle.await;
                continue;
            }
            if tokio::time::timeout_at(deadline, &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
        }
    }

    pub fn spawn_cache_invalidation_listener(self: &Arc<Self>) {
        crate::shutdown::spawn_key_epoch_listener(self);
    }
}

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: String,
    pub tenant_id: String,
    pub tenant_name: String,
    pub tenant_kms_revoked: bool,
    pub tenant_key_epoch: i64,
    pub email: String,
    pub tenant_role: Option<Role>,
    pub is_admin: bool,
    pub pii_patterns: Vec<PiiPatternRule>,
}

#[derive(Debug, Clone)]
pub struct AccessibleProject {
    pub project_id: String,
    pub group_id: String,
    pub group_prefix: String,
    pub slug: String,
    pub canonical_remote: String,
    pub aliases: Vec<String>,
    pub visibility: Visibility,
    pub wrapped_dek: Vec<u8>,
    pub effective_role: Role,
}

impl AccessibleProject {
    pub fn summary(&self) -> ProjectSummary {
        ProjectSummary {
            project_id: self.project_id.clone(),
            group_prefix: self.group_prefix.clone(),
            slug: self.slug.clone(),
            canonical_remote: self.canonical_remote.clone(),
            aliases: self.aliases.clone(),
            visibility: self.visibility,
            effective_role: self.effective_role,
        }
    }
}

pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
    pub purge_repo_remote: Option<String>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            purge_repo_remote: None,
        }
    }

    pub fn account_revoked() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "account_revoked",
            "An administrator deactivated this account.",
        )
    }

    pub fn project_revoked(remote: String) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "project_revoked".to_string(),
            message: format!(
                "Access to repository {remote} was revoked. Contact your administrator if you still need access."
            ),
            purge_repo_remote: Some(remote),
        }
    }

    pub fn internal<E: std::fmt::Display + std::any::Any>(err: E) -> Self {
        let any_err: &dyn std::any::Any = &err;
        let pg_ref = any_err.downcast_ref::<tokio_postgres::Error>().or_else(|| {
            any_err
                .downcast_ref::<anyhow::Error>()
                .and_then(|a| a.downcast_ref::<tokio_postgres::Error>())
        });
        if let Some(pg_err) = pg_ref {
            let (is_busy, summary) = crate::db::classify_pg_error(pg_err);
            if is_busy {
                tracing::warn!(summary = %summary, "database busy");
                return Self::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "db_busy",
                    "database temporarily busy",
                );
            }
            tracing::error!(summary = %summary, "internal database error");
            return Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal server error",
            );
        }
        let rendered = err.to_string();
        if rendered.contains(DB_POOL_ACQUIRE_TIMEOUT_MSG) {
            return Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "db_busy",
                "database connection pool busy",
            );
        }
        tracing::error!(error = %rendered, "internal server error");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "internal server error",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorBody {
                code: self.code,
                message: self.message,
                purge_repo_remote: self.purge_repo_remote,
            }),
        )
            .into_response()
    }
}

pub use crate::auth::{
    AuthContext, authenticate, authenticate_bearer_token, authenticate_session, constant_time_eq,
    extract_bearer, extract_cookie,
};

pub async fn tenant_excluded_remotes(
    state: &AppState,
    tenant_id: &str,
) -> Result<Vec<String>, ApiError> {
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let rows = db
        .query(
            "SELECT host_prefix FROM groups WHERE tenant_id = $1 ORDER BY host_prefix ASC",
            &[&tenant_id],
        )
        .await
        .map_err(ApiError::internal)?;
    Ok(rows.into_iter().map(|r| r.get(0)).collect())
}

pub async fn list_accessible_projects(
    state: &AppState,
    user: &AuthUser,
) -> Result<Vec<AccessibleProject>, ApiError> {
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let rows = db
        .query(
            "SELECT p.id, p.group_id, g.host_prefix, p.slug, p.canonical_remote,
                    p.visibility, g.visibility, p.wrapped_dek, gm.role, pm.role,
                    COALESCE(array_agg(pa.normalized_remote ORDER BY pa.normalized_remote)
                        FILTER (WHERE pa.normalized_remote IS NOT NULL), ARRAY[]::TEXT[])
             FROM projects p
             JOIN groups g ON g.id = p.group_id
             LEFT JOIN group_members gm ON gm.group_id = p.group_id AND gm.user_id = $2
             LEFT JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = $2
             LEFT JOIN project_aliases pa ON pa.project_id = p.id
             WHERE p.tenant_id = $1
             GROUP BY p.id, g.id, gm.role, pm.role
             ORDER BY p.canonical_remote ASC",
            &[&user.tenant_id, &user.user_id],
        )
        .await
        .map_err(ApiError::internal)?;
    let mut projects = Vec::new();
    for row in rows {
        let proj_vis_str: String = row.get(5);
        let grp_vis_str: String = row.get(6);
        let proj_vis = Visibility::parse(&proj_vis_str).unwrap_or(Visibility::Private);
        let grp_vis = Visibility::parse(&grp_vis_str).unwrap_or(Visibility::Private);
        let group_role: Option<String> = row.get(8);
        let project_role: Option<String> = row.get(9);
        let mut effective = user.tenant_role;
        if let Some(r) = group_role.as_deref().and_then(Role::parse) {
            effective = Some(effective.map_or(r, |cur| cur.max(r)));
        }
        if let Some(r) = project_role.as_deref().and_then(Role::parse) {
            effective = Some(effective.map_or(r, |cur| cur.max(r)));
        }
        if matches!(proj_vis, Visibility::Internal) || matches!(grp_vis, Visibility::Internal) {
            effective = Some(effective.map_or(Role::Guest, |cur| cur.max(Role::Guest)));
        }
        let Some(effective_role) = effective else {
            continue;
        };
        projects.push(AccessibleProject {
            project_id: row.get(0),
            group_id: row.get(1),
            group_prefix: row.get(2),
            slug: row.get(3),
            canonical_remote: row.get(4),
            aliases: row.get(10),
            visibility: proj_vis,
            wrapped_dek: row.get(7),
            effective_role,
        });
    }
    Ok(projects)
}

pub async fn project_exists_in_tenant(
    state: &AppState,
    tenant_id: &str,
    repo_remote: &str,
) -> Result<bool, ApiError> {
    let norm = normalize_remote(repo_remote);
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let row = db
        .query_opt(
            "SELECT p.id FROM projects p
             LEFT JOIN project_aliases pa ON pa.project_id = p.id AND pa.tenant_id = p.tenant_id
             WHERE p.tenant_id = $1 AND (p.canonical_remote = $2 OR pa.normalized_remote = $2)
             LIMIT 1",
            &[&tenant_id, &norm],
        )
        .await
        .map_err(ApiError::internal)?;
    Ok(row.is_some())
}

pub fn matches_remote(project: &AccessibleProject, norm_remote: &str) -> bool {
    project.canonical_remote == norm_remote || project.aliases.iter().any(|a| a == norm_remote)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_maps_db_pool_acquire_timeout_to_503_db_busy() {
        let busy = ApiError::internal(anyhow::anyhow!(
            "{DB_POOL_ACQUIRE_TIMEOUT_MSG} after 5000 ms (pool size 32)"
        ));
        assert_eq!(busy.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(busy.code, "db_busy");
        assert_eq!(busy.message, "database connection pool busy");

        let other = ApiError::internal("unexpected query error");
        assert_eq!(other.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(other.code, "internal_error");
    }
}
