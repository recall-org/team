use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::routing::{get, post};
use tower_http::compression::CompressionLayer;
use tower_http::timeout::TimeoutLayer;

use crate::admin::{
    admin_audit_logs, admin_create_group, admin_delete_retracted, admin_flush_keys,
    admin_invite_user, admin_revoke_user, admin_set_project_member, admin_set_tenant_pii, health,
};
use crate::admin_read::{
    admin_get_tenant_pii, admin_list_groups, admin_list_invites, admin_list_users, admin_overview,
};
use crate::auth_api::{activate_invite, get_me, list_projects};
use crate::ingest::ingest_batch;
use crate::ingest_v2::ingest_v2_batch;
use crate::lineage_api::{get_commit_lineage, get_pull_request_lineage};
use crate::observability::{
    build_cors_layer, make_http_trace_layer, propagate_request_id_layer, set_request_id_layer,
};
use crate::projects::enable_project;
use crate::search::handle_query;
use crate::session_detail_api::{get_session_detail, retract_project_session};
use crate::state::AppState;
use crate::web_auth::{
    create_browser_session, create_web_ticket, delete_browser_session, get_current_session,
    redeem_session_ticket,
};
use crate::webhook::{
    admin_get_tenant_forge, admin_set_tenant_forge, github_webhook_global, github_webhook_tenant,
};
use crate::workspace_api::{get_dashboard, get_project_detail};

pub const MAX_INGEST_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_WEBHOOK_BODY_BYTES: usize = 4 * 1024 * 1024;

pub fn build_router(state: Arc<AppState>) -> Router {
    crate::lineage_queue::ensure_lineage_worker_spawned(&state);
    let request_timeout = state.request_timeout;
    let ingest_timeout = state.ingest_timeout;
    let cors = build_cors_layer(&state.cors_origins);

    let standard_routes = Router::new()
        .route("/healthz", get(health))
        .route("/v1/auth/activate", post(activate_invite))
        .route("/v1/auth/web-ticket", post(create_web_ticket))
        .route(
            "/v1/auth/session",
            get(get_current_session)
                .post(create_browser_session)
                .delete(delete_browser_session),
        )
        .route("/v1/auth/session/ticket", post(redeem_session_ticket))
        .route("/v1/me", get(get_me))
        .route("/v1/dashboard", get(get_dashboard))
        .route("/v1/projects", get(list_projects))
        .route("/v1/projects/enable", post(enable_project))
        .route("/v1/projects/{project_id}", get(get_project_detail))
        .route(
            "/v1/projects/{project_id}/pulls/{pr_number}/lineage",
            get(get_pull_request_lineage),
        )
        .route("/v1/commits/{commit_sha}/lineage", get(get_commit_lineage))
        .route(
            "/v1/projects/{project_id}/sessions/{session_id}",
            get(get_session_detail),
        )
        .route(
            "/v1/projects/{project_id}/sessions/{session_id}/retract",
            post(retract_project_session),
        )
        .route(
            "/v1/sessions/retract",
            post(crate::session_retract::retract_upload),
        )
        .route("/v1/query", post(handle_query))
        .route(
            "/v1/webhooks/github",
            post(github_webhook_global).layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES)),
        )
        .route(
            "/v1/webhooks/github/{tenant_id}",
            post(github_webhook_tenant).layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES)),
        )
        .route("/v1/admin/overview", get(admin_overview))
        .route(
            "/v1/admin/groups",
            get(admin_list_groups).post(admin_create_group),
        )
        .route("/v1/admin/users", get(admin_list_users))
        .route("/v1/admin/users/revoke", post(admin_revoke_user))
        .route(
            "/v1/admin/invites",
            get(admin_list_invites).post(admin_invite_user),
        )
        .route("/v1/admin/flush-keys", post(admin_flush_keys))
        .route("/v1/admin/projects/members", post(admin_set_project_member))
        .route(
            "/v1/admin/tenant/pii",
            get(admin_get_tenant_pii).post(admin_set_tenant_pii),
        )
        .route(
            "/v1/admin/tenant/forge",
            get(admin_get_tenant_forge).post(admin_set_tenant_forge),
        )
        .route("/v1/admin/audit-logs", get(admin_audit_logs))
        .route("/v1/admin/retracted/delete", post(admin_delete_retracted))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            request_timeout,
        ));

    let ingest_routes = Router::new()
        .route(
            "/v1/sessions/ingest",
            post(ingest_batch).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/v1/sessions/ingest-v2",
            post(ingest_v2_batch).layer(DefaultBodyLimit::disable()),
        )
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            ingest_timeout,
        ));

    Router::new()
        .merge(standard_routes)
        .merge(ingest_routes)
        .layer(CompressionLayer::new().gzip(true))
        .layer(cors)
        .layer(make_http_trace_layer())
        .layer(propagate_request_id_layer())
        .layer(set_request_id_layer())
        .with_state(state)
}
