use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use team_proto::api::{ActivateInviteRequest, ActivateInviteResponse, MeResponse, ProjectSummary};
use uuid::Uuid;

use crate::crypto::{generate_secret_token, now_ms, sha256_hex};
use crate::state::{
    ApiError, AppState, authenticate, list_accessible_projects, tenant_excluded_remotes,
};

pub async fn activate_invite(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ActivateInviteRequest>,
) -> Result<Json<ActivateInviteResponse>, ApiError> {
    let code_hash = sha256_hex(req.invite_code.trim().as_bytes());
    let now = now_ms();
    let (token, user_id, email, tenant_id, tenant_name, pii_json) = {
        let mut db = state.db.get().await.map_err(ApiError::internal)?;
        let tx = db.transaction().await.map_err(ApiError::internal)?;
        let row = tx
            .query_opt(
                "SELECT i.tenant_id, t.name, i.email, i.tenant_role, i.group_id, i.group_role,
                        i.expires_at_ms, i.consumed_at_ms, t.pii_patterns_json
                 FROM invites i
                 JOIN tenants t ON t.id = i.tenant_id
                 WHERE i.code_hash = $1 FOR UPDATE",
                &[&code_hash],
            )
            .await
            .map_err(ApiError::internal)?;
        let Some(row) = row else {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_invite",
                "The invite code is not valid. Make sure that you copied the full code from your administrator.",
            ));
        };
        let expires_at: i64 = row.get(6);
        let consumed_at: Option<i64> = row.get(7);
        if consumed_at.is_some() || now > expires_at {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_invite",
                "This invite code expired or was used before. Ask an administrator for a new invite.",
            ));
        }

        let consumed = tx
            .execute(
                "UPDATE invites SET consumed_at_ms = $1 WHERE code_hash = $2 AND consumed_at_ms IS NULL",
                &[&now, &code_hash],
            )
            .await
            .map_err(ApiError::internal)?;
        if consumed != 1 {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_invite",
                "This invite code expired or was used before. Ask an administrator for a new invite.",
            ));
        }

        let tenant_id: String = row.get(0);
        let tenant_name: String = row.get(1);
        let email: String = row.get(2);
        let tenant_role: Option<String> = row.get(3);
        let group_id: Option<String> = row.get(4);
        let group_role: Option<String> = row.get(5);
        let pii_json: String = row.get(8);

        let existing_user = tx
            .query_opt(
                "SELECT id FROM users WHERE tenant_id = $1 AND email = $2",
                &[&tenant_id, &email],
            )
            .await
            .map_err(ApiError::internal)?;
        let (user_id, effective_tenant_role) = if let Some(u) = existing_user {
            let uid: String = u.get(0);
            let updated_role: Option<String> = tx
                .query_one(
                    "UPDATE users SET active = TRUE, revoked_at_ms = NULL, tenant_role = COALESCE($1, tenant_role) WHERE id = $2 RETURNING tenant_role",
                    &[&tenant_role, &uid],
                )
                .await
                .map_err(ApiError::internal)?
                .get(0);
            (uid, updated_role)
        } else {
            let uid = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO users (id, tenant_id, email, tenant_role, active, created_at_ms)
                 VALUES ($1, $2, $3, $4, TRUE, $5)",
                &[&uid, &tenant_id, &email, &tenant_role, &now],
            )
            .await
            .map_err(ApiError::internal)?;
            (uid, tenant_role)
        };

        if let (Some(gid), Some(grole)) = (group_id, group_role) {
            tx.execute(
                "INSERT INTO group_members (group_id, user_id, role) VALUES ($1, $2, $3)
                 ON CONFLICT (group_id, user_id) DO UPDATE SET role = EXCLUDED.role",
                &[&gid, &user_id, &grole],
            )
            .await
            .map_err(ApiError::internal)?;
        }

        let is_admin = effective_tenant_role.as_deref() == Some("owner");
        let token = generate_secret_token("rtk_");
        let token_hash = sha256_hex(token.as_bytes());
        tx.execute(
            "INSERT INTO api_tokens (token_hash, user_id, is_admin, created_at_ms)
             VALUES ($1, $2, $3, $4)",
            &[&token_hash, &user_id, &is_admin, &now],
        )
        .await
        .map_err(ApiError::internal)?;
        tx.commit().await.map_err(ApiError::internal)?;
        (token, user_id, email, tenant_id, tenant_name, pii_json)
    };

    let excluded_remotes = tenant_excluded_remotes(&state, &tenant_id).await?;
    let pii_patterns = serde_json::from_str(&pii_json).unwrap_or_default();
    Ok(Json(ActivateInviteResponse {
        token,
        user_id,
        email,
        tenant_name,
        excluded_remotes,
        pii_patterns,
    }))
}

pub async fn get_me(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<MeResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let excluded_remotes = tenant_excluded_remotes(&state, &user.tenant_id).await?;
    let projects: Vec<ProjectSummary> = list_accessible_projects(&state, &user)
        .await?
        .into_iter()
        .map(|p| p.summary())
        .collect();
    Ok(Json(MeResponse {
        user_id: user.user_id,
        email: user.email,
        tenant_id: user.tenant_id,
        tenant_name: user.tenant_name,
        tenant_role: user.tenant_role,
        is_admin: user.is_admin,
        excluded_remotes,
        pii_patterns: user.pii_patterns,
        projects,
    }))
}

pub async fn list_projects(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<Vec<ProjectSummary>>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let projects = list_accessible_projects(&state, &user)
        .await?
        .into_iter()
        .map(|p| p.summary())
        .collect();
    Ok(Json(projects))
}
