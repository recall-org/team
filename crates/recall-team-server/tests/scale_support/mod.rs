use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use recall_team_server::crypto::LocalEnvelopeKms;
use recall_team_server::db::DbPool;
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use team_proto::api::{
    CreateGroupRequest, EnableProjectRequest, IngestBatchRequest, IngestEventPayload,
    IngestSessionPayload, Visibility,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;

#[allow(dead_code)]
pub const LEGACY_SCHEMA_DDL: &str = "\
CREATE TABLE tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL, pii_patterns_json TEXT NOT NULL DEFAULT '[]', kms_revoked BOOLEAN NOT NULL DEFAULT FALSE, created_at_ms BIGINT NOT NULL);\
CREATE TABLE users (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), email TEXT NOT NULL, tenant_role TEXT, active BOOLEAN NOT NULL DEFAULT TRUE, created_at_ms BIGINT NOT NULL, revoked_at_ms BIGINT, UNIQUE(tenant_id, email));\
CREATE TABLE api_tokens (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), is_admin BOOLEAN NOT NULL DEFAULT FALSE, created_at_ms BIGINT NOT NULL, revoked_at_ms BIGINT);\
CREATE TABLE groups (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), host_prefix TEXT NOT NULL, visibility TEXT NOT NULL, maintainer_only_create BOOLEAN NOT NULL DEFAULT FALSE, created_at_ms BIGINT NOT NULL, UNIQUE(tenant_id, host_prefix));\
CREATE TABLE projects (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE, slug TEXT NOT NULL, canonical_remote TEXT NOT NULL, visibility TEXT NOT NULL, wrapped_dek BYTEA NOT NULL, created_at_ms BIGINT NOT NULL, UNIQUE(tenant_id, canonical_remote));\
CREATE TABLE sessions (session_id TEXT NOT NULL, project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE, tenant_id TEXT NOT NULL, author_user_id TEXT, author_label TEXT, source TEXT NOT NULL, source_id TEXT NOT NULL, started_at BIGINT NOT NULL, updated_at BIGINT, git_branch TEXT, head_commit TEXT, is_merged_pr BOOLEAN NOT NULL DEFAULT FALSE, outcome_badge TEXT, web_url TEXT, retract_state TEXT NOT NULL DEFAULT 'active', encrypted_header BYTEA NOT NULL, encrypted_messages BYTEA NOT NULL, encrypted_events BYTEA NOT NULL, ingested_at_ms BIGINT NOT NULL, PRIMARY KEY(project_id, session_id));\
CREATE TABLE session_blind_tokens (project_id TEXT NOT NULL, token_hmac BYTEA NOT NULL, session_id TEXT NOT NULL, PRIMARY KEY(project_id, token_hmac, session_id));\
CREATE TABLE session_file_tokens (project_id TEXT NOT NULL, path_hmac BYTEA NOT NULL, session_id TEXT NOT NULL, PRIMARY KEY(project_id, path_hmac, session_id));";

pub fn test_db_url() -> Option<String> {
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ if std::env::var("CI").is_ok() => panic!("TEST_DATABASE_URL must be set in CI"),
        _ => None,
    }
}

pub async fn post_json<Req: serde::Serialize + Send + 'static>(
    url: String,
    token: Option<String>,
    body: Req,
) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut req = agent.post(&url);
        if let Some(t) = token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        let mut resp = req.send_json(&body).unwrap();
        (
            resp.status().as_u16(),
            resp.body_mut()
                .with_config()
                .limit(136 * 1024 * 1024)
                .read_to_string()
                .unwrap(),
        )
    })
    .await
    .unwrap()
}

#[allow(dead_code)]
pub async fn get_text(url: String, token: Option<String>) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut req = agent.get(&url);
        if let Some(t) = token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        let mut resp = req.call().unwrap();
        (
            resp.status().as_u16(),
            resp.body_mut().read_to_string().unwrap(),
        )
    })
    .await
    .unwrap()
}

pub async fn spawn_replica(
    pool: DbPool,
    kms: Arc<LocalEnvelopeKms>,
    listen: bool,
) -> (String, Arc<AppState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let state =
        AppState::with_options(pool, kms, Duration::from_secs(300), None, Some(url.clone()))
            .unwrap();
    if listen {
        state.spawn_cache_invalidation_listener();
    }
    let app = build_router(Arc::clone(&state));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (url, state)
}

pub async fn create_group(base_url: &str, token: &str, prefix: &str) {
    let (st, _) = post_json(
        format!("{base_url}/v1/admin/groups"),
        Some(token.into()),
        CreateGroupRequest {
            host_prefix: prefix.into(),
            visibility: Visibility::Private,
            maintainer_only_create: false,
        },
    )
    .await;
    assert_eq!(st, 200);
}

pub async fn enable_repo(base_url: &str, token: &str, repo: &str) {
    let (st, _) = post_json(
        format!("{base_url}/v1/projects/enable"),
        Some(token.into()),
        EnableProjectRequest {
            repo_remote: repo.into(),
            aliases: Vec::new(),
            visibility: Some(Visibility::Private),
        },
    )
    .await;
    assert_eq!(st, 200);
}

pub async fn ingest(base_url: &str, token: &str, repo: &str, sessions: Vec<IngestSessionPayload>) {
    let (st, txt) = post_json(
        format!("{base_url}/v1/sessions/ingest"),
        Some(token.into()),
        IngestBatchRequest {
            repo_remote: repo.into(),
            sessions,
        },
    )
    .await;
    assert_eq!(st, 200, "ingest failed: {txt}");
}

#[allow(dead_code)]
pub async fn query_ids(base_url: &str, token: &str, req: TeamQueryRequest) -> Vec<String> {
    let (st, txt) = post_json(format!("{base_url}/v1/query"), Some(token.into()), req).await;
    assert_eq!(st, 200, "query failed: {txt}");
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&txt).unwrap() else {
        panic!("expected Hits: {txt}");
    };
    hits.into_iter().map(|h| h.session_id).collect()
}

#[allow(clippy::too_many_arguments)]
pub fn make_sess(
    sid: &str,
    source: &str,
    repo: &str,
    ts: i64,
    title: &str,
    msg: Option<&str>,
    branch: Option<&str>,
    head_commit: Option<&str>,
    events: Vec<IngestEventPayload>,
) -> IngestSessionPayload {
    IngestSessionPayload {
        session_id: sid.into(),
        source: source.into(),
        source_id: sid.into(),
        title: title.into(),
        summary: None,
        repo_remote: Some(repo.into()),
        started_at: ts - 1_000,
        updated_at: Some(ts),
        git_branch: branch.map(str::to_string),
        head_commit: head_commit.map(str::to_string),
        local_only: false,
        is_merged_pr: false,
        outcome_badge: None,
        web_url: None,
        messages: msg
            .map(|c| {
                vec![TeamMessage {
                    seq: 1,
                    role: "user".into(),
                    content: c.into(),
                    timestamp: Some(ts),
                }]
            })
            .unwrap_or_default(),
        events,
    }
}

#[allow(dead_code)]
pub fn file_ev(seq: u32, path: &str) -> IngestEventPayload {
    IngestEventPayload {
        seq,
        kind: "file_edit".into(),
        target: Some(path.into()),
        files: vec![path.into()],
    }
}

#[allow(dead_code)]
pub fn encrypt_v1_raw(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key).unwrap();
    let nonce = [0x42u8; 12];
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .unwrap();
    let mut out = Vec::with_capacity(13 + ct.len());
    out.push(1u8);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

#[allow(dead_code, clippy::too_many_arguments)]
pub async fn seed_pr_and_commit(
    db: &tokio_postgres::Client,
    pid: &str,
    pr_num: i64,
    branch: &str,
    sha: &str,
    files: &[String],
    opened_ms: i64,
    merged_ms: i64,
) {
    let url = format!("https://github.com/acme/lineage-scale/pull/{pr_num}");
    let title = format!("PR {pr_num}");
    db.execute(
        "INSERT INTO project_pull_requests
         (project_id, pr_number, title, state, head_branch, base_branch, head_sha, merge_commit_sha,
          is_default_branch, touched_files, html_url, opened_at_ms, updated_at_ms, merged_at_ms)
         VALUES ($1, $2, $3, 'merged', $4, 'main', $5, $5, TRUE, $6, $7, $8, $9, $9)",
        &[
            &pid, &pr_num, &title, &branch, &sha, &files, &url, &opened_ms, &merged_ms,
        ],
    )
    .await
    .unwrap();
    db.execute(
        "INSERT INTO project_commits VALUES ($1, $2, $3, $4, 'commit', $5, $6)",
        &[&pid, &sha, &branch, &pr_num, &files, &merged_ms],
    )
    .await
    .unwrap();
}
