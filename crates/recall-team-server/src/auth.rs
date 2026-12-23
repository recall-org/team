use axum::http::{HeaderMap, Method, StatusCode, header};
use team_proto::api::{PiiPatternRule, Role};

use crate::crypto::{now_ms, sha256_hex};
use crate::state::{ApiError, AppState, AuthUser, WEB_COOKIE_NAME};

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub user: AuthUser,
    pub csrf_token: Option<String>,
    pub expires_at_ms: Option<i64>,
    pub is_cookie_auth: bool,
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
                && !v.trim().is_empty()
            {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub fn extract_bearer(headers: &HeaderMap) -> Result<String, ApiError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "missing token"))?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "invalid token"))?;
    Ok(token.to_string())
}

pub async fn authenticate_bearer_token(
    state: &AppState,
    token: &str,
) -> Result<AuthUser, ApiError> {
    let token = token.trim();
    if token.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid token",
        ));
    }
    let hash = sha256_hex(token.as_bytes());
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let row = db
        .query_opt(
            "SELECT u.id, u.tenant_id, t.name, u.email, u.tenant_role, u.active,
                    at.is_admin, at.revoked_at_ms, t.pii_patterns_json, t.kms_revoked,
                    t.key_epoch
             FROM api_tokens at
             JOIN users u ON u.id = at.user_id
             JOIN tenants t ON t.id = u.tenant_id
             WHERE at.token_hash = $1",
            &[&hash],
        )
        .await
        .map_err(ApiError::internal)?;
    let Some(row) = row else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "API token is not valid. Make sure that you copied the full token, or request a new invite.",
        ));
    };
    let active: bool = row.get(5);
    let revoked_at: Option<i64> = row.get(7);
    if !active || revoked_at.is_some() {
        return Err(ApiError::account_revoked());
    }
    let tenant_role_str: Option<String> = row.get(4);
    let pii_json: String = row.get(8);
    let pii_patterns: Vec<PiiPatternRule> = serde_json::from_str(&pii_json).unwrap_or_default();
    let tenant_role = tenant_role_str.as_deref().and_then(Role::parse);
    let token_is_admin: bool = row.get(6);
    Ok(AuthUser {
        user_id: row.get(0),
        tenant_id: row.get(1),
        tenant_name: row.get(2),
        tenant_kms_revoked: row.get(9),
        tenant_key_epoch: row.get(10),
        email: row.get(3),
        tenant_role,
        is_admin: token_is_admin || tenant_role == Some(Role::Owner),
        pii_patterns,
    })
}

fn is_state_changing_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

pub async fn authenticate_session(
    state: &AppState,
    method: &Method,
    headers: &HeaderMap,
) -> Result<AuthContext, ApiError> {
    if headers.contains_key(header::AUTHORIZATION) {
        let token = extract_bearer(headers)?;
        let user = authenticate_bearer_token(state, &token).await?;
        return Ok(AuthContext {
            user,
            csrf_token: None,
            expires_at_ms: None,
            is_cookie_auth: false,
        });
    }
    let Some(raw_cookie) = extract_cookie(headers, WEB_COOKIE_NAME) else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing authentication",
        ));
    };
    let hash = sha256_hex(raw_cookie.as_bytes());
    let now = now_ms();
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let row = db
        .query_opt(
            "SELECT u.id, u.tenant_id, t.name, u.email, u.tenant_role, u.active,
                    t.pii_patterns_json, t.kms_revoked, ws.csrf_token, ws.expires_at_ms,
                    t.key_epoch
             FROM web_sessions ws
             JOIN users u ON u.id = ws.user_id
             JOIN tenants t ON t.id = u.tenant_id
             WHERE ws.session_token_hash = $1",
            &[&hash],
        )
        .await
        .map_err(ApiError::internal)?;
    let Some(row) = row else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Your browser session expired. Sign in again.",
        ));
    };
    let active: bool = row.get(5);
    let expires_at_ms: i64 = row.get(9);
    if !active {
        return Err(ApiError::account_revoked());
    }
    if expires_at_ms <= now {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Your browser session expired. Sign in again.",
        ));
    }
    let csrf_token: String = row.get(8);
    if is_state_changing_method(method) {
        let provided = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !constant_time_eq(csrf_token.as_bytes(), provided.as_bytes()) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "csrf_invalid",
                "invalid CSRF token",
            ));
        }
    }
    let tenant_role_str: Option<String> = row.get(4);
    let pii_json: String = row.get(6);
    let pii_patterns: Vec<PiiPatternRule> = serde_json::from_str(&pii_json).unwrap_or_default();
    let tenant_role = tenant_role_str.as_deref().and_then(Role::parse);
    let is_admin = tenant_role == Some(Role::Owner);
    Ok(AuthContext {
        user: AuthUser {
            user_id: row.get(0),
            tenant_id: row.get(1),
            tenant_name: row.get(2),
            tenant_kms_revoked: row.get(7),
            tenant_key_epoch: row.get(10),
            email: row.get(3),
            tenant_role,
            is_admin,
            pii_patterns,
        },
        csrf_token: Some(csrf_token),
        expires_at_ms: Some(expires_at_ms),
        is_cookie_auth: true,
    })
}

pub async fn authenticate(
    state: &AppState,
    method: &Method,
    headers: &HeaderMap,
) -> Result<AuthUser, ApiError> {
    authenticate_session(state, method, headers)
        .await
        .map(|ctx| ctx.user)
}
