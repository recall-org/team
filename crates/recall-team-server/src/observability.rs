use std::time::Duration;

use axum::http::{HeaderName, HeaderValue, Method, Request, Response, header};
use tower_http::classify::{ServerErrorsAsFailures, SharedClassifier};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::{MakeSpan, OnResponse, TraceLayer};
use tracing::{Span, info};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");
pub const CSRF_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-csrf-token");
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
pub const MIN_REQUEST_TIMEOUT_SECS: u64 = 1;
pub const MAX_REQUEST_TIMEOUT_SECS: u64 = 600;
pub const DEFAULT_INGEST_TIMEOUT_SECS: u64 = 300;
pub const MIN_INGEST_TIMEOUT_SECS: u64 = 30;
pub const MAX_INGEST_TIMEOUT_SECS: u64 = 1800;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Json,
    Pretty,
}

impl LogFormat {
    pub fn from_env() -> Self {
        match std::env::var("RECALL_TEAM_LOG_FORMAT")
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("json") => Self::Json,
            _ => Self::Pretty,
        }
    }
}

pub fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("recall_team_server=info,tower_http=info"));
    let registry = tracing_subscriber::registry().with(filter);
    match LogFormat::from_env() {
        LogFormat::Json => {
            let _ = registry
                .with(
                    tracing_subscriber::fmt::layer()
                        .json()
                        .with_writer(std::io::stderr)
                        .with_current_span(true)
                        .with_span_list(false),
                )
                .try_init();
        }
        LogFormat::Pretty => {
            let _ = registry
                .with(
                    tracing_subscriber::fmt::layer()
                        .compact()
                        .with_writer(std::io::stderr),
                )
                .try_init();
        }
    }
}

pub fn request_timeout_from_env() -> Duration {
    let secs = std::env::var("RECALL_TEAM_REQUEST_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(MIN_REQUEST_TIMEOUT_SECS, MAX_REQUEST_TIMEOUT_SECS))
        .unwrap_or(DEFAULT_REQUEST_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

pub fn ingest_timeout_from_env() -> Duration {
    let secs = std::env::var("RECALL_TEAM_INGEST_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(MIN_INGEST_TIMEOUT_SECS, MAX_INGEST_TIMEOUT_SECS))
        .unwrap_or(DEFAULT_INGEST_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

pub fn parse_cors_origins(raw: Option<&str>) -> Vec<HeaderValue> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|origin| {
            let trimmed = origin.trim_end_matches('/');
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                HeaderValue::from_str(trimmed).ok()
            } else {
                None
            }
        })
        .collect()
}

pub fn build_cors_layer(origins: &[HeaderValue]) -> CorsLayer {
    if origins.is_empty() {
        return CorsLayer::new().expose_headers([REQUEST_ID_HEADER]);
    }
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins.to_vec()))
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            CSRF_TOKEN_HEADER,
            REQUEST_ID_HEADER,
        ])
        .expose_headers([REQUEST_ID_HEADER])
}

pub fn set_request_id_layer() -> SetRequestIdLayer<MakeRequestUuid> {
    SetRequestIdLayer::new(REQUEST_ID_HEADER, MakeRequestUuid)
}

pub fn propagate_request_id_layer() -> PropagateRequestIdLayer {
    PropagateRequestIdLayer::new(REQUEST_ID_HEADER)
}

#[derive(Debug, Clone, Copy)]
pub struct HttpMakeSpan;

impl<B> MakeSpan<B> for HttpMakeSpan {
    fn make_span(&mut self, req: &Request<B>) -> Span {
        let request_id = req
            .headers()
            .get(&REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("-");
        tracing::info_span!(
            "http_request",
            request_id = %request_id,
            method = %req.method(),
            path = %req.uri().path(),
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub struct HttpOnRequest;

impl<B> tower_http::trace::OnRequest<B> for HttpOnRequest {
    fn on_request(&mut self, _request: &Request<B>, _span: &Span) {}
}

#[derive(Debug, Clone, Copy)]
pub struct HttpOnResponse;

impl<B> OnResponse<B> for HttpOnResponse {
    fn on_response(self, res: &Response<B>, latency: Duration, _span: &Span) {
        info!(
            status = res.status().as_u16(),
            latency_ms = latency.as_millis() as u64,
            "request completed"
        );
    }
}

pub type HttpTraceLayer = TraceLayer<
    SharedClassifier<ServerErrorsAsFailures>,
    HttpMakeSpan,
    HttpOnRequest,
    HttpOnResponse,
>;

pub fn make_http_trace_layer() -> HttpTraceLayer {
    TraceLayer::new_for_http()
        .make_span_with(HttpMakeSpan)
        .on_request(HttpOnRequest)
        .on_response(HttpOnResponse)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cors_origins_filters_invalid_entries() {
        let parsed = parse_cors_origins(Some(
            " https://app.acme.io/ , http://localhost:5173, *, invalid-origin ",
        ));
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], "https://app.acme.io");
        assert_eq!(parsed[1], "http://localhost:5173");
    }

    #[test]
    fn parse_cors_origins_empty_when_unset() {
        assert!(parse_cors_origins(None).is_empty());
        assert!(parse_cors_origins(Some("   ")).is_empty());
    }

    #[tokio::test]
    async fn timeout_and_request_id_middleware_return_408_and_header() {
        use axum::Router;
        use axum::http::StatusCode;
        use axum::routing::get;
        use tower::ServiceExt;
        use tower_http::timeout::TimeoutLayer;

        let app = Router::new()
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    "late"
                }),
            )
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                Duration::from_millis(25),
            ))
            .layer(propagate_request_id_layer())
            .layer(set_request_id_layer());

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/slow")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
        assert!(resp.headers().get(&REQUEST_ID_HEADER).is_some());
    }
}
