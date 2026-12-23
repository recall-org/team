use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, Method};
use team_proto::api::{
    AdminGroupSummary, AdminGroupsResponse, AdminInviteSummary, AdminInvitesResponse,
    AdminOverviewResponse, AdminUserSummary, AdminUsersResponse, Role, TenantPiiResponse,
    Visibility,
};

use crate::admin::require_admin;
use crate::state::{ApiError, AppState, authenticate};

pub async fn admin_overview(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<AdminOverviewResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let active_user_count: i64 = db
        .query_one(
            "SELECT count(*) FROM users WHERE tenant_id = $1 AND active = TRUE",
            &[&user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?
        .get(0);
    let total_user_count: i64 = db
        .query_one(
            "SELECT count(*) FROM users WHERE tenant_id = $1",
            &[&user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?
        .get(0);
    let group_count: i64 = db
        .query_one(
            "SELECT count(*) FROM groups WHERE tenant_id = $1",
            &[&user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?
        .get(0);
    let project_count: i64 = db
        .query_one(
            "SELECT count(*) FROM projects WHERE tenant_id = $1",
            &[&user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?
        .get(0);
    let read_audit_count: i64 = db
        .query_one(
            "SELECT count(*) FROM read_audit_logs WHERE tenant_id = $1",
            &[&user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?
        .get(0);
    let tenant_row = db
        .query_one(
            "SELECT kms_revoked, key_epoch, github_webhook_secret_enc IS NOT NULL
             FROM tenants WHERE id = $1",
            &[&user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(AdminOverviewResponse {
        tenant_id: user.tenant_id,
        tenant_name: user.tenant_name,
        active_user_count,
        total_user_count,
        group_count,
        project_count,
        read_audit_count,
        kms_revoked: tenant_row.get(0),
        key_epoch: tenant_row.get(1),
        webhook_configured: tenant_row.get(2),
        pii_pattern_count: user.pii_patterns.len() as i64,
    }))
}

pub async fn admin_list_groups(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<AdminGroupsResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let rows = db
        .query(
            "SELECT g.id, g.host_prefix, g.visibility, g.maintainer_only_create, g.created_at_ms,
                    (SELECT count(*) FROM projects p WHERE p.group_id = g.id),
                    (SELECT count(*) FROM group_members gm WHERE gm.group_id = g.id)
             FROM groups g
             WHERE g.tenant_id = $1
             ORDER BY g.host_prefix ASC",
            &[&user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?;
    let groups = rows
        .into_iter()
        .map(|r| {
            let vis_str: String = r.get(2);
            AdminGroupSummary {
                group_id: r.get(0),
                host_prefix: r.get(1),
                visibility: Visibility::parse(&vis_str).unwrap_or(Visibility::Private),
                maintainer_only_create: r.get(3),
                created_at_ms: r.get(4),
                project_count: r.get(5),
                member_count: r.get(6),
            }
        })
        .collect();
    Ok(Json(AdminGroupsResponse { groups }))
}

pub async fn admin_list_users(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<AdminUsersResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let rows = db
        .query(
            "SELECT u.id, u.email, u.tenant_role, u.active, u.created_at_ms, u.revoked_at_ms,
                    (COALESCE(u.tenant_role = 'owner', FALSE)
                     OR EXISTS(
                         SELECT 1 FROM api_tokens at
                         WHERE at.user_id = u.id AND at.is_admin = TRUE AND at.revoked_at_ms IS NULL
                     ))
             FROM users u
             WHERE u.tenant_id = $1
             ORDER BY u.created_at_ms DESC, u.email ASC",
            &[&user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?;
    let users = rows
        .into_iter()
        .map(|r| {
            let role_str: Option<String> = r.get(2);
            AdminUserSummary {
                id: r.get(0),
                email: r.get(1),
                tenant_role: role_str.as_deref().and_then(Role::parse),
                is_admin: r.get(6),
                active: r.get(3),
                created_at_ms: r.get(4),
                revoked_at_ms: r.get(5),
            }
        })
        .collect();
    Ok(Json(AdminUsersResponse { users }))
}

pub async fn admin_list_invites(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<AdminInvitesResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let rows = db
        .query(
            "SELECT i.email, i.tenant_role, i.group_id, g.host_prefix, i.group_role,
                    i.expires_at_ms, i.consumed_at_ms
             FROM invites i
             LEFT JOIN groups g ON g.id = i.group_id
             WHERE i.tenant_id = $1
             ORDER BY i.expires_at_ms DESC
             LIMIT 200",
            &[&user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?;
    let invites = rows
        .into_iter()
        .map(|r| {
            let tenant_role_str: Option<String> = r.get(1);
            let group_role_str: Option<String> = r.get(4);
            AdminInviteSummary {
                email: r.get(0),
                tenant_role: tenant_role_str.as_deref().and_then(Role::parse),
                group_id: r.get(2),
                group_prefix: r.get(3),
                group_role: group_role_str.as_deref().and_then(Role::parse),
                expires_at_ms: r.get(5),
                consumed_at_ms: r.get(6),
            }
        })
        .collect();
    Ok(Json(AdminInvitesResponse { invites }))
}

pub async fn admin_get_tenant_pii(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<TenantPiiResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    Ok(Json(TenantPiiResponse {
        pii_patterns: user.pii_patterns,
    }))
}
