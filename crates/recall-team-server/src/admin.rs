use std::sync::Arc;

use anyhow::{Context, Result, bail};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};
use team_proto::api::{
    AuditLogsResponse, CreateGroupRequest, CreateGroupResponse, DeleteRetractedRequest,
    FlushKeysRequest, FlushKeysResponse, InviteUserRequest, InviteUserResponse, ReadAuditEntry,
    RevokeUserRequest, RevokeUserResponse, Role, SetProjectMemberRequest, SetTenantPiiRequest,
};
use team_proto::remote::normalize_remote;
use tokio_postgres::Client;
use uuid::Uuid;

use crate::crypto::{generate_secret_token, now_ms, sha256_hex};
use crate::state::{ApiError, AppState, AuthUser, KEY_EPOCH_CHANNEL, authenticate};

const DEFAULT_AUDIT_LOGS_LIMIT: i64 = 1_000;
const MIN_AUDIT_LOGS_LIMIT: i64 = 1;
const MAX_AUDIT_LOGS_LIMIT: i64 = 5_000;

#[derive(Debug, Default, Deserialize)]
pub struct AuditLogsQuery {
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub before_id: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct ProvisionOwnerOutput {
    pub tenant_id: String,
    pub tenant_name: String,
    pub user_id: String,
    pub email: String,
    pub admin_token: String,
}

#[derive(Debug, Serialize)]
pub struct IssueTokenOutput {
    pub tenant_id: String,
    pub tenant_name: String,
    pub user_id: String,
    pub email: String,
    pub is_admin: bool,
    pub token: String,
}

pub async fn provision_owner_db(
    db: &Client,
    tenant_name: &str,
    email: &str,
) -> Result<ProvisionOwnerOutput> {
    let now = now_ms();
    let tenant_id = Uuid::new_v4().to_string();
    let user_id = Uuid::new_v4().to_string();
    db.execute(
        "INSERT INTO tenants (id, name, pii_patterns_json, kms_revoked, created_at_ms)
         VALUES ($1, $2, '[]', FALSE, $3)",
        &[&tenant_id, &tenant_name, &now],
    )
    .await
    .context("insert tenant")?;
    db.execute(
        "INSERT INTO users (id, tenant_id, email, tenant_role, active, created_at_ms)
         VALUES ($1, $2, $3, 'owner', TRUE, $4)",
        &[
            &user_id,
            &tenant_id,
            &email.trim().to_ascii_lowercase(),
            &now,
        ],
    )
    .await
    .context("insert owner user")?;
    let admin_token = generate_secret_token("rtk_");
    let token_hash = sha256_hex(admin_token.as_bytes());
    db.execute(
        "INSERT INTO api_tokens (token_hash, user_id, is_admin, created_at_ms)
         VALUES ($1, $2, TRUE, $3)",
        &[&token_hash, &user_id, &now],
    )
    .await
    .context("insert owner api token")?;
    Ok(ProvisionOwnerOutput {
        tenant_id,
        tenant_name: tenant_name.to_string(),
        user_id,
        email: email.trim().to_ascii_lowercase(),
        admin_token,
    })
}

pub async fn issue_token_db(
    db: &Client,
    email: &str,
    tenant: Option<&str>,
) -> Result<IssueTokenOutput> {
    let norm_email = email.trim().to_ascii_lowercase();
    if norm_email.is_empty() {
        bail!("Email must not be empty.");
    }
    let tenant_filter = tenant.map(str::trim).filter(|s| !s.is_empty());
    let rows = db
        .query(
            "SELECT u.id, u.tenant_id, t.name, u.email, u.tenant_role, u.active,
                    EXISTS(
                        SELECT 1 FROM api_tokens at
                        WHERE at.user_id = u.id AND at.is_admin = TRUE AND at.revoked_at_ms IS NULL
                    ) AS has_admin_token
             FROM users u
             JOIN tenants t ON t.id = u.tenant_id
             WHERE LOWER(u.email) = $1
               AND ($2::TEXT IS NULL OR t.id = $2 OR LOWER(t.name) = LOWER($2))
             ORDER BY t.created_at_ms ASC, u.created_at_ms ASC",
            &[&norm_email, &tenant_filter],
        )
        .await
        .context("lookup user for token recovery")?;
    if rows.is_empty() {
        if let Some(filter) = tenant_filter {
            bail!("No user with email {norm_email} was found in tenant {filter}.");
        }
        bail!("No user with email {norm_email} was found.");
    }
    let active_rows: Vec<_> = rows.iter().filter(|row| row.get::<_, bool>(5)).collect();
    if active_rows.is_empty() {
        bail!(
            "Account for {norm_email} is deactivated. Re-invite the user before issuing a token."
        );
    }
    if active_rows.len() > 1 {
        let tenants: Vec<String> = active_rows
            .iter()
            .map(|row| {
                let tid: String = row.get(1);
                let tname: String = row.get(2);
                format!("{tname} ({tid})")
            })
            .collect();
        bail!(
            "Multiple active accounts match {norm_email}: {}. Pass --tenant <tenant-name-or-id> to choose one.",
            tenants.join(", ")
        );
    }
    let row = active_rows[0];
    let user_id: String = row.get(0);
    let tenant_id: String = row.get(1);
    let tenant_name: String = row.get(2);
    let user_email: String = row.get(3);
    let tenant_role: Option<String> = row.get(4);
    let has_admin_token: bool = row.get(6);
    let is_admin = tenant_role.as_deref() == Some("owner") || has_admin_token;
    let token = generate_secret_token("rtk_");
    let token_hash = sha256_hex(token.as_bytes());
    let now = now_ms();
    db.execute(
        "INSERT INTO api_tokens (token_hash, user_id, is_admin, created_at_ms)
         VALUES ($1, $2, $3, $4)",
        &[&token_hash, &user_id, &is_admin, &now],
    )
    .await
    .context("insert api token")?;
    Ok(IssueTokenOutput {
        tenant_id,
        tenant_name,
        user_id,
        email: user_email,
        is_admin,
        token,
    })
}

pub(crate) fn require_admin(user: &AuthUser) -> Result<(), ApiError> {
    if user.is_admin || user.tenant_role == Some(Role::Owner) {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "admin_required",
        "Owner or administrator privileges are required for this action.",
    ))
}

pub async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    if state.is_shutting_down() {
        return (StatusCode::SERVICE_UNAVAILABLE, "shutting down");
    }
    let Ok(db) = state.db.get().await else {
        return (StatusCode::SERVICE_UNAVAILABLE, "db unavailable");
    };
    match db.query_one("SELECT 1", &[]).await {
        Ok(_) => (StatusCode::OK, "ok"),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "db unavailable"),
    }
}

pub async fn admin_create_group(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<CreateGroupRequest>,
) -> Result<Json<CreateGroupResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let prefix = normalize_remote(&req.host_prefix);
    if prefix.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Repository prefix must not be empty. Enter a value such as github.com/acme.",
        ));
    }
    let group_id = Uuid::new_v4().to_string();
    let db = state.db.get().await.map_err(ApiError::internal)?;
    db.execute(
        "INSERT INTO groups (id, tenant_id, host_prefix, visibility, maintainer_only_create, created_at_ms)
         VALUES ($1, $2, $3, $4, $5, $6)",
        &[
            &group_id,
            &user.tenant_id,
            &prefix,
            &req.visibility.as_str(),
            &req.maintainer_only_create,
            &now_ms(),
        ],
    )
    .await
    .map_err(ApiError::internal)?;
    Ok(Json(CreateGroupResponse {
        group_id,
        host_prefix: prefix,
        visibility: req.visibility,
        maintainer_only_create: req.maintainer_only_create,
    }))
}

pub async fn admin_invite_user(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<InviteUserRequest>,
) -> Result<Json<InviteUserResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let email = req.email.trim().to_ascii_lowercase();
    if email.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "email must not be empty",
        ));
    }
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let group_id = if let Some(prefix) = &req.group_prefix {
        let norm = normalize_remote(prefix);
        let row = db
            .query_opt(
                "SELECT id FROM groups WHERE tenant_id = $1 AND host_prefix = $2",
                &[&user.tenant_id, &norm],
            )
            .await
            .map_err(ApiError::internal)?;
        let Some(row) = row else {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "group_not_found",
                format!(
                    "Group {norm} was not found. Create the group before inviting users to it."
                ),
            ));
        };
        Some(row.get::<_, String>(0))
    } else {
        None
    };

    let invite_code = generate_secret_token("inv_");
    let code_hash = sha256_hex(invite_code.as_bytes());
    let ttl_hours = req.ttl_hours.unwrap_or(72).clamp(1, 24 * 30);
    let expires_at_ms = now_ms() + (ttl_hours as i64) * 3_600_000;
    let tenant_role_str = req.tenant_role.map(|r| r.as_str().to_string());
    let group_role_str = req.group_role.map(|r| r.as_str().to_string());

    db.execute(
        "INSERT INTO invites (code_hash, tenant_id, email, tenant_role, group_id, group_role, expires_at_ms)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        &[
            &code_hash,
            &user.tenant_id,
            &email,
            &tenant_role_str,
            &group_id,
            &group_role_str,
            &expires_at_ms,
        ],
    )
    .await
    .map_err(ApiError::internal)?;

    Ok(Json(InviteUserResponse {
        invite_code,
        email,
        expires_at_ms,
    }))
}

pub async fn admin_revoke_user(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<RevokeUserRequest>,
) -> Result<Json<RevokeUserResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let email = req.email.trim().to_ascii_lowercase();
    let now = now_ms();
    let revoked = {
        let mut db = state.db.get().await.map_err(ApiError::internal)?;
        let tx = db.transaction().await.map_err(ApiError::internal)?;
        tx.execute(
            "UPDATE invites SET consumed_at_ms = $1
             WHERE tenant_id = $2 AND email = $3 AND consumed_at_ms IS NULL",
            &[&now, &user.tenant_id, &email],
        )
        .await
        .map_err(ApiError::internal)?;
        let row = tx
            .query_opt(
                "SELECT id FROM users WHERE tenant_id = $1 AND email = $2",
                &[&user.tenant_id, &email],
            )
            .await
            .map_err(ApiError::internal)?;
        let found = if let Some(row) = row {
            let target_id: String = row.get(0);
            tx.execute(
                "UPDATE users SET active = FALSE, revoked_at_ms = $1 WHERE id = $2",
                &[&now, &target_id],
            )
            .await
            .map_err(ApiError::internal)?;
            tx.execute(
                "UPDATE api_tokens SET revoked_at_ms = $1 WHERE user_id = $2 AND revoked_at_ms IS NULL",
                &[&now, &target_id],
            )
            .await
            .map_err(ApiError::internal)?;
            tx.execute("DELETE FROM web_sessions WHERE user_id = $1", &[&target_id])
                .await
                .map_err(ApiError::internal)?;
            true
        } else {
            false
        };
        tx.execute(
            "UPDATE tenants SET key_epoch = key_epoch + 1 WHERE id = $1",
            &[&user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?;
        tx.execute(
            "SELECT pg_notify($1, $2)",
            &[&KEY_EPOCH_CHANNEL, &user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?;
        tx.commit().await.map_err(ApiError::internal)?;
        found
    };
    state.flush_tenant_deks(&user.tenant_id);
    Ok(Json(RevokeUserResponse { email, revoked }))
}

pub async fn admin_flush_keys(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<FlushKeysRequest>,
) -> Result<Json<FlushKeysResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let kms_revoked = {
        let mut db = state.db.get().await.map_err(ApiError::internal)?;
        let tx = db.transaction().await.map_err(ApiError::internal)?;
        let kms_revoked = if req.revoke_kms {
            tx.execute(
                "UPDATE tenants SET kms_revoked = TRUE, key_epoch = key_epoch + 1 WHERE id = $1",
                &[&user.tenant_id],
            )
            .await
            .map_err(ApiError::internal)?;
            true
        } else if req.restore_kms {
            tx.execute(
                "UPDATE tenants SET kms_revoked = FALSE, key_epoch = key_epoch + 1 WHERE id = $1",
                &[&user.tenant_id],
            )
            .await
            .map_err(ApiError::internal)?;
            false
        } else {
            tx.execute(
                "UPDATE tenants SET key_epoch = key_epoch + 1 WHERE id = $1",
                &[&user.tenant_id],
            )
            .await
            .map_err(ApiError::internal)?;
            user.tenant_kms_revoked
        };
        tx.execute(
            "SELECT pg_notify($1, $2)",
            &[&KEY_EPOCH_CHANNEL, &user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?;
        tx.commit().await.map_err(ApiError::internal)?;
        kms_revoked
    };
    state.flush_tenant_deks(&user.tenant_id);
    Ok(Json(FlushKeysResponse {
        flushed: true,
        kms_revoked,
    }))
}

pub async fn admin_set_project_member(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<SetProjectMemberRequest>,
) -> Result<StatusCode, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let norm = normalize_remote(&req.repo_remote);
    let email = req.email.trim().to_ascii_lowercase();
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let proj_row = db
        .query_opt(
            "SELECT p.id FROM projects p
             LEFT JOIN project_aliases pa ON pa.project_id = p.id AND pa.tenant_id = p.tenant_id
             WHERE p.tenant_id = $1 AND (p.canonical_remote = $2 OR pa.normalized_remote = $2)
             LIMIT 1",
            &[&user.tenant_id, &norm],
        )
        .await
        .map_err(ApiError::internal)?;
    let Some(proj_row) = proj_row else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "project_not_found",
            format!("project {norm} not found"),
        ));
    };
    let user_row = db
        .query_opt(
            "SELECT id FROM users WHERE tenant_id = $1 AND email = $2",
            &[&user.tenant_id, &email],
        )
        .await
        .map_err(ApiError::internal)?;
    let Some(user_row) = user_row else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "user_not_found",
            format!("user {email} not found"),
        ));
    };
    let project_id: String = proj_row.get(0);
    let member_id: String = user_row.get(0);
    db.execute(
        "INSERT INTO project_members (project_id, user_id, role) VALUES ($1, $2, $3)
         ON CONFLICT (project_id, user_id) DO UPDATE SET role = EXCLUDED.role",
        &[&project_id, &member_id, &req.role.as_str()],
    )
    .await
    .map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn admin_set_tenant_pii(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<SetTenantPiiRequest>,
) -> Result<StatusCode, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let json = serde_json::to_string(&req.pii_patterns).map_err(ApiError::internal)?;
    let db = state.db.get().await.map_err(ApiError::internal)?;
    db.execute(
        "UPDATE tenants SET pii_patterns_json = $1 WHERE id = $2",
        &[&json, &user.tenant_id],
    )
    .await
    .map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn admin_audit_logs(
    State(state): State<Arc<AppState>>,
    Query(query): Query<AuditLogsQuery>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<AuditLogsResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_AUDIT_LOGS_LIMIT)
        .clamp(MIN_AUDIT_LOGS_LIMIT, MAX_AUDIT_LOGS_LIMIT);
    let fetch_limit = limit.saturating_add(1);
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let mut rows = db
        .query(
            "SELECT l.id, l.project_id, p.canonical_remote, l.session_id,
                    l.viewer_email, l.viewer_role, l.surface, l.viewed_at_ms
             FROM read_audit_logs l
             JOIN projects p ON p.id = l.project_id
             WHERE l.tenant_id = $1 AND ($2::BIGINT IS NULL OR l.id < $2)
             ORDER BY l.id DESC
             LIMIT $3",
            &[&user.tenant_id, &query.before_id, &fetch_limit],
        )
        .await
        .map_err(ApiError::internal)?;
    let has_more = rows.len() > limit as usize;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_before_id = if has_more {
        rows.last().map(|r| r.get::<_, i64>(0))
    } else {
        None
    };
    let mut entries: Vec<ReadAuditEntry> = rows
        .into_iter()
        .map(|r| ReadAuditEntry {
            id: r.get(0),
            project_id: r.get(1),
            canonical_remote: r.get(2),
            session_id: r.get(3),
            viewer_email: r.get(4),
            viewer_role: r.get(5),
            surface: r.get(6),
            viewed_at_ms: r.get(7),
        })
        .collect();
    entries.reverse();
    Ok(Json(AuditLogsResponse {
        entries,
        has_more,
        next_before_id,
    }))
}

pub async fn admin_delete_retracted(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<DeleteRetractedRequest>,
) -> Result<StatusCode, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    crate::session_retract::admin_delete_retracted_and_forks(
        &state,
        &user.tenant_id,
        &req.session_id,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
