use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use team_proto::api::{EnableProjectRequest, EnableProjectResponse, Role, Visibility};
use team_proto::remote::{normalize_remote, project_slug_from_remote, remote_matches_prefix};
use tokio_postgres::Transaction;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::crypto::{generate_random_32, now_ms};
use crate::kms::KmsProvider;
use crate::state::{
    ApiError, AppState, authenticate, list_accessible_projects, matches_remote,
    project_exists_in_tenant, tenant_excluded_remotes,
};

pub async fn enable_project(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<EnableProjectRequest>,
) -> Result<Json<EnableProjectResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let norm_remote = normalize_remote(&req.repo_remote);
    if norm_remote.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "repo_remote must not be empty",
        ));
    }

    let accessible = list_accessible_projects(&state, &user).await?;
    if let Some(existing) = accessible.iter().find(|p| matches_remote(p, &norm_remote)) {
        if !existing.effective_role.can_ingest() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "guest role cannot enable project sync",
            ));
        }
        if !req.aliases.is_empty() {
            validate_and_bind_aliases(
                &state,
                &user.tenant_id,
                &existing.project_id,
                &existing.group_prefix,
                existing.effective_role,
                &req.aliases,
            )
            .await?;
        }
        let refreshed = list_accessible_projects(&state, &user).await?;
        let project = refreshed
            .into_iter()
            .find(|p| p.project_id == existing.project_id)
            .ok_or_else(|| ApiError::internal("enabled project disappeared"))?;
        let excluded_remotes = tenant_excluded_remotes(&state, &user.tenant_id).await?;
        return Ok(Json(EnableProjectResponse {
            project: project.summary(),
            excluded_remotes,
            pii_patterns: user.pii_patterns,
        }));
    }

    if project_exists_in_tenant(&state, &user.tenant_id, &norm_remote).await? {
        return Err(ApiError::project_revoked(norm_remote));
    }

    let group_rows = {
        let db = state.db.get().await.map_err(ApiError::internal)?;
        db.query(
            "SELECT g.id, g.host_prefix, g.visibility, g.maintainer_only_create, gm.role
             FROM groups g
             LEFT JOIN group_members gm ON gm.group_id = g.id AND gm.user_id = $2
             WHERE g.tenant_id = $1
             ORDER BY length(g.host_prefix) DESC",
            &[&user.tenant_id, &user.user_id],
        )
        .await
        .map_err(ApiError::internal)?
    };

    if group_rows.is_empty() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "outside_corporate_namespace",
            "No repository groups are configured for this workspace. Ask an administrator to create a group at /admin/groups (for example github.com/acme) before enabling this repository.",
        ));
    }

    let matched = group_rows.into_iter().find(|row| {
        let prefix: String = row.get(1);
        remote_matches_prefix(&norm_remote, &prefix)
    });
    let Some(group_row) = matched else {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "outside_corporate_namespace",
            format!(
                "Repository {norm_remote} does not match any allowed group prefix in this workspace. Ask an administrator to add its prefix at /admin/groups."
            ),
        ));
    };

    let group_id: String = group_row.get(0);
    let group_prefix: String = group_row.get(1);
    let group_vis_str: String = group_row.get(2);
    let maintainer_only: bool = group_row.get(3);
    let group_role_str: Option<String> = group_row.get(4);
    let mut effective_group_role = user.tenant_role;
    if let Some(r) = group_role_str.as_deref().and_then(Role::parse) {
        effective_group_role = Some(effective_group_role.map_or(r, |cur| cur.max(r)));
    }
    let can_create = match effective_group_role {
        Some(Role::Owner | Role::Maintainer) => true,
        Some(Role::Developer) => !maintainer_only,
        _ => false,
    };
    if !can_create {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "project_creation_restricted",
            format!(
                "Your role cannot enable new repositories in group {group_prefix}. Ask a maintainer or owner to enable this repository."
            ),
        ));
    }

    let default_vis = Visibility::parse(&group_vis_str).unwrap_or(Visibility::Private);
    let visibility = req.visibility.unwrap_or(default_vis);
    if matches!(default_vis, Visibility::Private)
        && matches!(visibility, Visibility::Internal)
        && !matches!(effective_group_role, Some(Role::Maintainer | Role::Owner))
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only maintainers or owners can set internal visibility inside a private group",
        ));
    }

    let clean_aliases = validate_aliases(
        &group_prefix,
        effective_group_role.unwrap_or(Role::Developer),
        &req.aliases,
    )?;

    if user.tenant_kms_revoked {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "kms_unavailable",
            "Session encryption is locked by an administrator. Ask an administrator to restore key access at /admin/security.",
        ));
    }

    let mut dek = generate_random_32();
    let wrapped_dek = state.kms.wrap_dek(&dek).map_err(|err| {
        dek.zeroize();
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "kms_unavailable",
            err.to_string(),
        )
    })?;
    dek.zeroize();

    let project_id = Uuid::new_v4().to_string();
    let slug = project_slug_from_remote(&norm_remote);
    {
        let mut db = state.db.get().await.map_err(ApiError::internal)?;
        let tx = db.transaction().await.map_err(ApiError::internal)?;
        tx.execute(
            "INSERT INTO projects (id, tenant_id, group_id, slug, canonical_remote, visibility, wrapped_dek, created_at_ms)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &project_id,
                &user.tenant_id,
                &group_id,
                &slug,
                &norm_remote,
                &visibility.as_str(),
                &wrapped_dek,
                &now_ms(),
            ],
        )
        .await
        .map_err(ApiError::internal)?;
        tx.execute(
            "INSERT INTO project_aliases (tenant_id, normalized_remote, project_id)
             VALUES ($1, $2, $3) ON CONFLICT (tenant_id, normalized_remote) DO NOTHING",
            &[&user.tenant_id, &norm_remote, &project_id],
        )
        .await
        .map_err(ApiError::internal)?;
        for alias in &clean_aliases {
            insert_alias(&tx, &user.tenant_id, &project_id, alias).await?;
        }
        tx.commit().await.map_err(ApiError::internal)?;
    }

    let refreshed = list_accessible_projects(&state, &user).await?;
    let project = refreshed
        .into_iter()
        .find(|p| p.project_id == project_id)
        .ok_or_else(|| ApiError::internal("created project not accessible"))?;
    let excluded_remotes = tenant_excluded_remotes(&state, &user.tenant_id).await?;
    Ok(Json(EnableProjectResponse {
        project: project.summary(),
        excluded_remotes,
        pii_patterns: user.pii_patterns,
    }))
}

fn validate_aliases(
    group_prefix: &str,
    role: Role,
    aliases: &[String],
) -> Result<Vec<String>, ApiError> {
    let mut cleaned = Vec::new();
    for raw in aliases {
        let norm = normalize_remote(raw);
        if norm.is_empty() {
            continue;
        }
        if !remote_matches_prefix(&norm, group_prefix) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "outside_corporate_namespace",
                format!("alias {norm} must stay within group {group_prefix}"),
            ));
        }
        cleaned.push(norm);
    }
    if !cleaned.is_empty() && !matches!(role, Role::Developer | Role::Maintainer | Role::Owner) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "insufficient privileges to bind aliases",
        ));
    }
    Ok(cleaned)
}

async fn validate_and_bind_aliases(
    state: &AppState,
    tenant_id: &str,
    project_id: &str,
    group_prefix: &str,
    role: Role,
    aliases: &[String],
) -> Result<(), ApiError> {
    if !matches!(role, Role::Maintainer | Role::Owner) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only maintainers or owners can bind aliases to an existing project",
        ));
    }
    let cleaned = validate_aliases(group_prefix, role, aliases)?;
    let mut db = state.db.get().await.map_err(ApiError::internal)?;
    let tx = db.transaction().await.map_err(ApiError::internal)?;
    for alias in &cleaned {
        insert_alias(&tx, tenant_id, project_id, alias).await?;
    }
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(())
}

async fn insert_alias(
    tx: &Transaction<'_>,
    tenant_id: &str,
    project_id: &str,
    norm_alias: &str,
) -> Result<(), ApiError> {
    let existing = tx
        .query_opt(
            "SELECT project_id FROM project_aliases WHERE tenant_id = $1 AND normalized_remote = $2",
            &[&tenant_id, &norm_alias],
        )
        .await
        .map_err(ApiError::internal)?;
    if let Some(row) = existing {
        let owner_project: String = row.get(0);
        if owner_project != project_id {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "alias_conflict",
                format!("remote alias {norm_alias} is already bound to another project"),
            ));
        }
        return Ok(());
    }
    tx.execute(
        "INSERT INTO project_aliases (tenant_id, normalized_remote, project_id) VALUES ($1, $2, $3)",
        &[&tenant_id, &norm_alias, &project_id],
    )
    .await
    .map_err(ApiError::internal)?;
    Ok(())
}
