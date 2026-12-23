use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use team_proto::api::{
    BrowserSessionResponse, CreateBrowserSessionRequest, CurrentSessionResponse,
    RedeemWebTicketRequest, Role, SessionUser, WebTicketResponse,
};

use crate::crypto::{generate_secret_token, now_ms, sha256_hex};
use crate::state::{
    ApiError, AppState, AuthUser, WEB_COOKIE_NAME, authenticate, authenticate_bearer_token,
    authenticate_session, extract_cookie,
};

pub const WEB_SESSION_TTL_MS: i64 = 12 * 3_600_000;
const WEB_TICKET_TTL_MS: i64 = 60_000;

fn session_user_from_auth(user: &AuthUser) -> SessionUser {
    SessionUser {
        user_id: user.user_id.clone(),
        email: user.email.clone(),
        tenant_id: user.tenant_id.clone(),
        tenant_name: user.tenant_name.clone(),
        tenant_role: user.tenant_role,
        is_admin: user.is_admin,
    }
}

pub fn build_session_cookie(state: &AppState, raw_token: &str, max_age: i64) -> String {
    let secure = if state.uses_https() { "; Secure" } else { "" };
    format!(
        "{WEB_COOKIE_NAME}={raw_token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{secure}"
    )
}

pub fn attach_no_store_headers(resp: &mut Response) {
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

pub async fn issue_web_session(
    state: &AppState,
    user_id: &str,
) -> Result<(String, String, i64), ApiError> {
    let raw_session = generate_secret_token("ws_");
    let hash = sha256_hex(raw_session.as_bytes());
    let csrf = generate_secret_token("csrf_");
    let now = now_ms();
    let expires_at_ms = now + WEB_SESSION_TTL_MS;
    let db = state.db.get().await.map_err(ApiError::internal)?;
    db.execute(
        "INSERT INTO web_sessions (session_token_hash, user_id, csrf_token, expires_at_ms, created_at_ms)
         VALUES ($1, $2, $3, $4, $5)",
        &[&hash, &user_id, &csrf, &expires_at_ms, &now],
    )
    .await
    .map_err(ApiError::internal)?;
    let cookie = build_session_cookie(state, &raw_session, WEB_SESSION_TTL_MS / 1000);
    Ok((cookie, csrf, expires_at_ms))
}

pub async fn create_web_ticket(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<WebTicketResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let raw_ticket = generate_secret_token("wtk_");
    let ticket_hash = sha256_hex(raw_ticket.as_bytes());
    let now = now_ms();
    let expires_at_ms = now + WEB_TICKET_TTL_MS;
    {
        let db = state.db.get().await.map_err(ApiError::internal)?;
        db.execute(
            "DELETE FROM web_login_tickets WHERE expires_at_ms <= $1",
            &[&now],
        )
        .await
        .map_err(ApiError::internal)?;
        db.execute(
            "INSERT INTO web_login_tickets (ticket_hash, user_id, expires_at_ms, created_at_ms)
             VALUES ($1, $2, $3, $4)",
            &[&ticket_hash, &user.user_id, &expires_at_ms, &now],
        )
        .await
        .map_err(ApiError::internal)?;
    }
    let login_url = match state.effective_ui_base_url() {
        Some(base) => format!("{base}/login/ticket?t={raw_ticket}"),
        None => format!("/login/ticket?t={raw_ticket}"),
    };
    Ok(Json(WebTicketResponse {
        login_url,
        expires_at_ms,
    }))
}

pub async fn create_browser_session(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateBrowserSessionRequest>,
) -> Response {
    let user = match authenticate_bearer_token(&state, &req.token).await {
        Ok(u) => u,
        Err(err) => {
            let mut resp = err.into_response();
            attach_no_store_headers(&mut resp);
            return resp;
        }
    };
    let (cookie, csrf_token, expires_at_ms) = match issue_web_session(&state, &user.user_id).await {
        Ok(issued) => issued,
        Err(err) => {
            let mut resp = err.into_response();
            attach_no_store_headers(&mut resp);
            return resp;
        }
    };
    let body = BrowserSessionResponse {
        is_admin: user.is_admin,
        user: session_user_from_auth(&user),
        csrf_token,
        expires_at_ms,
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    attach_no_store_headers(&mut resp);
    resp
}

pub async fn redeem_session_ticket(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RedeemWebTicketRequest>,
) -> Response {
    let raw_ticket = req.ticket.trim();
    if raw_ticket.is_empty() {
        let mut resp = ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_ticket",
            "The sign-in link is not valid. Run recall team web to open a new link.",
        )
        .into_response();
        attach_no_store_headers(&mut resp);
        return resp;
    }
    let ticket_hash = sha256_hex(raw_ticket.as_bytes());
    let now = now_ms();
    let row = {
        let db = match state.db.get().await {
            Ok(db) => db,
            Err(err) => {
                let mut resp = ApiError::internal(err).into_response();
                attach_no_store_headers(&mut resp);
                return resp;
            }
        };
        match db
            .query_opt(
                "WITH consumed AS (
                    DELETE FROM web_login_tickets
                    WHERE ticket_hash = $1 AND expires_at_ms > $2
                    RETURNING user_id
                 )
                 SELECT u.id, u.tenant_id, t.name, u.email, u.tenant_role, u.active
                 FROM consumed c
                 JOIN users u ON u.id = c.user_id
                 JOIN tenants t ON t.id = u.tenant_id",
                &[&ticket_hash, &now],
            )
            .await
        {
            Ok(r) => r,
            Err(err) => {
                let mut resp = ApiError::internal(err).into_response();
                attach_no_store_headers(&mut resp);
                return resp;
            }
        }
    };
    let Some(row) = row else {
        let mut resp = ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_ticket",
            "This sign-in link expired or was used before. Run recall team web to open a new link.",
        )
        .into_response();
        attach_no_store_headers(&mut resp);
        return resp;
    };
    let active: bool = row.get(5);
    if !active {
        let mut resp = ApiError::account_revoked().into_response();
        attach_no_store_headers(&mut resp);
        return resp;
    }
    let user_id: String = row.get(0);
    let tenant_id: String = row.get(1);
    let tenant_name: String = row.get(2);
    let email: String = row.get(3);
    let tenant_role_str: Option<String> = row.get(4);
    let tenant_role = tenant_role_str.as_deref().and_then(Role::parse);
    let is_admin = tenant_role == Some(Role::Owner);
    let (cookie, csrf_token, expires_at_ms) = match issue_web_session(&state, &user_id).await {
        Ok(issued) => issued,
        Err(err) => {
            let mut resp = err.into_response();
            attach_no_store_headers(&mut resp);
            return resp;
        }
    };
    let body = BrowserSessionResponse {
        user: SessionUser {
            user_id,
            email,
            tenant_id,
            tenant_name,
            tenant_role,
            is_admin,
        },
        csrf_token,
        is_admin,
        expires_at_ms,
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    attach_no_store_headers(&mut resp);
    resp
}

pub async fn get_current_session(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let ctx = authenticate_session(&state, &method, &headers).await?;
    let body = CurrentSessionResponse {
        is_admin: ctx.user.is_admin,
        user: session_user_from_auth(&ctx.user),
        csrf_token: ctx.csrf_token,
        expires_at_ms: ctx.expires_at_ms,
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    attach_no_store_headers(&mut resp);
    Ok(resp)
}

pub async fn delete_browser_session(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let _ctx = authenticate_session(&state, &method, &headers).await?;
    if let Some(raw_cookie) = extract_cookie(&headers, WEB_COOKIE_NAME) {
        let hash = sha256_hex(raw_cookie.as_bytes());
        let db = state.db.get().await.map_err(ApiError::internal)?;
        db.execute(
            "DELETE FROM web_sessions WHERE session_token_hash = $1",
            &[&hash],
        )
        .await
        .map_err(ApiError::internal)?;
    }
    let clear = build_session_cookie(&state, "", 0);
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    attach_no_store_headers(&mut resp);
    Ok(resp)
}
