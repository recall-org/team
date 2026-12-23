use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use serde_json::{Value, json};
use team_proto::api::{
    Role, SetTenantForgeRequest, SetTenantForgeResponse, TenantForgeStatusResponse,
};
use zeroize::Zeroizing;

use crate::crypto::{decrypt_blob, encrypt_blob, generate_random_32, now_ms};
use crate::forge::{ForgeProvider, GitHubApp};
use crate::kms::KmsProvider;
use crate::lineage_queue::{drain_jobs_within_budget, webhook_inline_budget};
use crate::state::{ApiError, AppState, AuthUser, KEY_EPOCH_CHANNEL, authenticate};
use crate::webhook_events::{
    PullRequestWebhookPayload, PushWebhookPayload, handle_pull_request_event, handle_push_event,
};

fn require_admin(user: &AuthUser) -> Result<(), ApiError> {
    if user.is_admin || user.tenant_role == Some(Role::Owner) {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "admin_required",
        "Owner or administrator privileges are required for this action.",
    ))
}

fn webhook_secret_aad(tenant_id: &str) -> Vec<u8> {
    format!("recall-team/v1/{tenant_id}/github-webhook-secret").into_bytes()
}

pub async fn admin_get_tenant_forge(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<TenantForgeStatusResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let configured: bool = db
        .query_one(
            "SELECT github_webhook_secret_enc IS NOT NULL FROM tenants WHERE id = $1",
            &[&user.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?
        .get(0);
    Ok(Json(TenantForgeStatusResponse {
        tenant_webhook_path: format!("/v1/webhooks/github/{}", user.tenant_id),
        tenant_id: user.tenant_id,
        configured,
    }))
}

pub async fn admin_set_tenant_forge(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<SetTenantForgeRequest>,
) -> Result<Json<SetTenantForgeResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    require_admin(&user)?;
    let secret = req.webhook_secret.trim();
    if secret.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "webhook_secret must not be empty",
        ));
    }
    let dek = Zeroizing::new(generate_random_32());
    let wrapped_dek = state.kms.wrap_dek(&dek).map_err(|err| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "kms_unavailable",
            err.to_string(),
        )
    })?;
    let secret_enc = encrypt_blob(
        &dek,
        &webhook_secret_aad(&user.tenant_id),
        secret.as_bytes(),
    )
    .map_err(ApiError::internal)?;
    {
        let mut db = state.db.get().await.map_err(ApiError::internal)?;
        let tx = db.transaction().await.map_err(ApiError::internal)?;
        tx.execute(
            "UPDATE tenants
             SET github_webhook_wrapped_dek = $2,
                 github_webhook_secret_enc = $3,
                 key_epoch = key_epoch + 1
             WHERE id = $1",
            &[&user.tenant_id, &wrapped_dek, &secret_enc],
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
    }
    state.flush_tenant_deks(&user.tenant_id);
    Ok(Json(SetTenantForgeResponse {
        webhook_path: format!("/v1/webhooks/github/{}", user.tenant_id),
        tenant_id: user.tenant_id,
    }))
}

pub async fn github_webhook_global(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let app = state.default_github_app.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "webhook_not_configured",
            "server GitHub webhook secret is not configured",
        )
    })?;
    verify_signature(app.as_ref(), &headers, &body)?;
    process_github_webhook(&state, None, &headers, &body).await
}

pub async fn github_webhook_tenant(
    State(state): State<Arc<AppState>>,
    Path(tenant_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let row = {
        let db = state.db.get().await.map_err(ApiError::internal)?;
        db.query_opt(
            "SELECT kms_revoked, key_epoch, github_webhook_wrapped_dek, github_webhook_secret_enc
             FROM tenants WHERE id = $1",
            &[&tenant_id],
        )
        .await
        .map_err(ApiError::internal)?
    };
    let Some(row) = row else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "tenant_not_found",
            "unknown tenant",
        ));
    };
    let kms_revoked: bool = row.get(0);
    let key_epoch: i64 = row.get(1);
    let wrapped_dek: Option<Vec<u8>> = row.get(2);
    let secret_enc: Option<Vec<u8>> = row.get(3);
    let (Some(wrapped_dek), Some(secret_enc)) = (wrapped_dek, secret_enc) else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "webhook_not_configured",
            "tenant GitHub webhook secret is not configured",
        ));
    };
    let dek = state
        .unwrap_project_dek_epoch(
            &tenant_id,
            kms_revoked,
            key_epoch,
            "__github_webhook__",
            &wrapped_dek,
        )
        .map_err(|err| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "kms_unavailable",
                err.to_string(),
            )
        })?;
    let secret_bytes = Zeroizing::new(
        decrypt_blob(&dek, &webhook_secret_aad(&tenant_id), &secret_enc)
            .map_err(ApiError::internal)?,
    );
    let app = GitHubApp::new(secret_bytes.as_slice().to_vec()).map_err(ApiError::internal)?;
    verify_signature(&app, &headers, &body)?;
    process_github_webhook(&state, Some(&tenant_id), &headers, &body).await
}

fn verify_signature(
    app: &dyn ForgeProvider,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), ApiError> {
    let sig = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !app.verify_webhook(sig, body) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_signature",
            "invalid GitHub webhook signature",
        ));
    }
    Ok(())
}

async fn process_github_webhook(
    state: &Arc<AppState>,
    scoped_tenant: Option<&str>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Json<Value>, ApiError> {
    let event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "missing_event",
                "missing X-GitHub-Event header",
            )
        })?;

    let delivery = headers
        .get("x-github-delivery")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let scope_key = scoped_tenant.unwrap_or("__global__");

    enum ParsedWebhook {
        Push(PushWebhookPayload),
        PullRequest(Box<PullRequestWebhookPayload>),
        Ignored(String),
    }

    let parsed = match event {
        "ping" => return Ok(Json(json!({"status": "pong"}))),
        "push" => ParsedWebhook::Push(serde_json::from_slice(body).map_err(|err| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_payload",
                format!("invalid push payload: {err}"),
            )
        })?),
        "pull_request" => {
            ParsedWebhook::PullRequest(Box::new(serde_json::from_slice(body).map_err(|err| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_payload",
                    format!("invalid pull_request payload: {err}"),
                )
            })?))
        }
        other => ParsedWebhook::Ignored(other.to_string()),
    };

    let (mut response, job_ids) = {
        let mut db = state.db.get().await.map_err(ApiError::internal)?;
        let tx = db.transaction().await.map_err(ApiError::internal)?;
        if let Some(delivery_id) = delivery {
            let inserted = tx
                .execute(
                    "INSERT INTO webhook_deliveries (scope_key, delivery_id, received_at_ms)
                     VALUES ($1, $2, $3) ON CONFLICT (scope_key, delivery_id) DO NOTHING",
                    &[&scope_key, &delivery_id, &now_ms()],
                )
                .await
                .map_err(ApiError::internal)?;
            if inserted == 0 {
                return Ok(Json(json!({"status": "duplicate", "event": event})));
            }
        }
        let result = match parsed {
            ParsedWebhook::Push(payload) => {
                let (matched, jobs) = handle_push_event(&tx, scoped_tenant, payload).await?;
                (
                    json!({"status": "processed", "event": "push", "projects": matched}),
                    jobs,
                )
            }
            ParsedWebhook::PullRequest(payload) => {
                let (matched, jobs) =
                    handle_pull_request_event(&tx, scoped_tenant, *payload).await?;
                (
                    json!({"status": "processed", "event": "pull_request", "projects": matched}),
                    jobs,
                )
            }
            ParsedWebhook::Ignored(other) => {
                (json!({"status": "ignored", "event": other}), Vec::new())
            }
        };
        tx.commit().await.map_err(ApiError::internal)?;
        result
    };

    if !job_ids.is_empty() {
        let finished =
            drain_jobs_within_budget(state, &job_ids, webhook_inline_budget(state)).await;
        if !finished && let Some(obj) = response.as_object_mut() {
            obj.insert("status".to_string(), json!("queued"));
        }
    }

    Ok(Json(response))
}
