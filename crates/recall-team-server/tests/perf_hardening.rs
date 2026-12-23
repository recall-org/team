use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db, connect_db_pool};
use recall_team_server::forge::GitHubApp;
use recall_team_server::lineage::correlate_project_lineage;
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use sha2::Sha256;
use team_proto::api::{
    CreateGroupRequest, EnableProjectRequest, EnableProjectResponse, IngestBatchRequest,
    IngestBatchResponse, IngestEventPayload, IngestSessionPayload, Visibility,
};
use team_proto::federation::TeamMessage;
use tokio::net::TcpListener;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

fn test_db_url() -> Option<String> {
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ if std::env::var("CI").is_ok() => panic!("TEST_DATABASE_URL must be set in CI"),
        _ => None,
    }
}

fn sign_webhook(secret: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

async fn post_json<Req: serde::Serialize + Send + 'static>(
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
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap();
        (status, text)
    })
    .await
    .unwrap()
}

async fn get_raw(url: String) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut resp = agent.get(&url).call().unwrap();
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap();
        (status, text)
    })
    .await
    .unwrap()
}

async fn post_webhook(url: String, secret: Vec<u8>, event: &'static str, body: String) -> u16 {
    tokio::task::spawn_blocking(move || {
        let sig = sign_webhook(&secret, body.as_bytes());
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let resp = agent
            .post(&url)
            .header("Content-Type", "application/json")
            .header("X-GitHub-Event", event)
            .header("X-GitHub-Delivery", &Uuid::new_v4().to_string())
            .header("X-Hub-Signature-256", &sig)
            .send(body.as_bytes())
            .unwrap();
        resp.status().as_u16()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn db_pool_concurrency_dead_connection_replacement_and_healthz() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("pool_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), 4).await.unwrap();
    assert_eq!(pool.max_size(), 4);

    let mut handles = Vec::new();
    for _ in 0..16 {
        let p = pool.clone();
        handles.push(tokio::spawn(async move {
            let client = p.get().await.unwrap();
            let row = client
                .query_one("SELECT pg_backend_pid(), pg_sleep(0.02)", &[])
                .await
                .unwrap();
            row.get::<_, i32>(0)
        }));
    }
    let mut pids = BTreeSet::new();
    for h in handles {
        pids.insert(h.await.unwrap());
    }
    assert!(pids.len() >= 2 && pids.len() <= 4);

    let admin_conn = connect_db(&db_url, Some(&schema)).await.unwrap();
    for &pid in &pids {
        let _ = admin_conn
            .execute("SELECT pg_terminate_backend($1)", &[&pid])
            .await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let replacement_pid = {
        let client = pool.get().await.unwrap();
        client
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get::<_, i32>(0)
    };
    assert!(!pids.contains(&replacement_pid));

    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let state = AppState::new(pool, kms, Duration::from_secs(300)).unwrap();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let (st, body) = get_raw(format!("{base_url}/healthz")).await;
    assert_eq!(st, 200);
    assert_eq!(body, "ok");
}

#[tokio::test]
async fn incremental_lineage_matches_full_project_lineage() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("lin_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = pool.get().await.unwrap();
        provision_owner_db(&client, "Acme Perf", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let secret = b"perf-webhook-secret".to_vec();
    let github_app = Arc::new(GitHubApp::new(secret.clone()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let state = AppState::with_options(
        pool.clone(),
        kms,
        Duration::from_secs(300),
        Some(github_app),
        Some(base_url.clone()),
    )
    .unwrap();
    let app = build_router(Arc::clone(&state));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let (st, _) = post_json(
        format!("{base_url}/v1/admin/groups"),
        Some(owner.admin_token.clone()),
        CreateGroupRequest {
            host_prefix: "github.com/acme".into(),
            visibility: Visibility::Private,
            maintainer_only_create: false,
        },
    )
    .await;
    assert_eq!(st, 200);

    let (st, txt) = post_json(
        format!("{base_url}/v1/projects/enable"),
        Some(owner.admin_token.clone()),
        EnableProjectRequest {
            repo_remote: "git@github.com:acme/perf-repo.git".into(),
            aliases: Vec::new(),
            visibility: Some(Visibility::Private),
        },
    )
    .await;
    assert_eq!(st, 200);
    let enabled: EnableProjectResponse = serde_json::from_str(&txt).unwrap();

    let push_body = serde_json::json!({
        "ref": "refs/heads/feat/perf-pool",
        "repository": {
            "full_name": "acme/perf-repo",
            "html_url": "https://github.com/acme/perf-repo",
            "default_branch": "main"
        },
        "commits": [{
            "id": "1111111111111111111111111111111111111111",
            "message": "pool db connections",
            "timestamp": "2026-04-01T10:00:00Z",
            "added": [],
            "modified": ["crates/recall-team-server/src/db.rs"],
            "removed": []
        }]
    })
    .to_string();
    let st = post_webhook(
        format!("{base_url}/v1/webhooks/github"),
        secret.clone(),
        "push",
        push_body,
    )
    .await;
    assert_eq!(st, 200);

    let pr_body = serde_json::json!({
        "action": "closed",
        "repository": {
            "full_name": "acme/perf-repo",
            "html_url": "https://github.com/acme/perf-repo",
            "default_branch": "main"
        },
        "pull_request": {
            "number": 10,
            "title": "Pool postgres connections",
            "state": "closed",
            "merged": true,
            "html_url": "https://github.com/acme/perf-repo/pull/10",
            "created_at": "2026-04-01T09:50:00Z",
            "updated_at": "2026-04-01T10:05:00Z",
            "merged_at": "2026-04-01T10:05:00Z",
            "merge_commit_sha": "2222222222222222222222222222222222222222",
            "head": {
                "ref": "feat/perf-pool",
                "sha": "1111111111111111111111111111111111111111"
            },
            "base": {
                "ref": "main",
                "sha": "0000000000000000000000000000000000000000"
            }
        }
    })
    .to_string();
    let st = post_webhook(
        format!("{base_url}/v1/webhooks/github"),
        secret,
        "pull_request",
        pr_body,
    )
    .await;
    assert_eq!(st, 200);

    let now = now_ms();
    let s1 = IngestSessionPayload {
        session_id: "sess-matched".into(),
        source: "codex".into(),
        source_id: "src-1".into(),
        title: "Implement DbPool".into(),
        summary: Some("Add semaphore pool".into()),
        repo_remote: Some("github.com/acme/perf-repo".into()),
        started_at: now - 60_000,
        updated_at: Some(now),
        git_branch: Some("feat/perf-pool".into()),
        head_commit: Some("1111111111111111111111111111111111111111".into()),
        local_only: false,
        is_merged_pr: false,
        outcome_badge: None,
        web_url: None,
        messages: vec![TeamMessage {
            seq: 1,
            role: "user".into(),
            content: "Implement DbPool in db.rs".into(),
            timestamp: None,
        }],
        events: vec![IngestEventPayload {
            seq: 1,
            kind: "file_write".into(),
            target: Some("crates/recall-team-server/src/db.rs".into()),
            files: vec!["crates/recall-team-server/src/db.rs".into()],
        }],
    };
    let s2 = IngestSessionPayload {
        session_id: "sess-unrelated".into(),
        source: "codex".into(),
        source_id: "src-2".into(),
        title: "Unrelated docs tweak".into(),
        summary: None,
        repo_remote: Some("github.com/acme/perf-repo".into()),
        started_at: now - 30_000,
        updated_at: Some(now),
        git_branch: Some("feat/docs-only".into()),
        head_commit: Some("9999999999999999999999999999999999999999".into()),
        local_only: false,
        is_merged_pr: false,
        outcome_badge: None,
        web_url: None,
        messages: vec![TeamMessage {
            seq: 1,
            role: "user".into(),
            content: "Fix typo in README".into(),
            timestamp: None,
        }],
        events: vec![IngestEventPayload {
            seq: 1,
            kind: "file_write".into(),
            target: Some("README.md".into()),
            files: vec!["README.md".into()],
        }],
    };

    for sess in [s1, s2] {
        let (st, txt) = post_json(
            format!("{base_url}/v1/sessions/ingest"),
            Some(owner.admin_token.clone()),
            IngestBatchRequest {
                repo_remote: "github.com/acme/perf-repo".into(),
                sessions: vec![sess],
            },
        )
        .await;
        assert_eq!(st, 200);
        let resp: IngestBatchResponse = serde_json::from_str(&txt).unwrap();
        assert_eq!(resp.accepted, 1);
    }

    #[derive(Debug, PartialEq, Eq)]
    struct LineageLinkRow {
        session_id: String,
        pr_number: i64,
        tier: String,
        score: i32,
        signals: Vec<String>,
        files: Vec<String>,
    }

    let snapshot = |pool: recall_team_server::db::DbPool, project_id: String| async move {
        let db = pool.get().await.unwrap();
        let links: Vec<LineageLinkRow> = db
            .query(
                "SELECT session_id, pr_number, confidence_tier, confidence_score,
                        matched_signals, matched_files
                 FROM session_lineage_links
                 WHERE project_id = $1
                 ORDER BY session_id ASC, pr_number ASC",
                &[&project_id],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| LineageLinkRow {
                session_id: r.get(0),
                pr_number: r.get(1),
                tier: r.get(2),
                score: r.get(3),
                signals: r.get(4),
                files: r.get(5),
            })
            .collect();
        let commits: Vec<(String, String, Option<i64>, String, i32)> = db
            .query(
                "SELECT commit_sha, session_id, pr_number, confidence_tier, confidence_score
                 FROM session_commit_links
                 WHERE project_id = $1
                 ORDER BY commit_sha ASC, session_id ASC",
                &[&project_id],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
            .collect();
        let sessions: Vec<(String, Option<String>, bool)> = db
            .query(
                "SELECT session_id, outcome_badge, is_merged_pr
                 FROM sessions
                 WHERE project_id = $1
                 ORDER BY session_id ASC",
                &[&project_id],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();
        (links, commits, sessions)
    };

    let incremental_state = snapshot(pool.clone(), enabled.project.project_id.clone()).await;
    assert_eq!(incremental_state.0.len(), 1);
    assert_eq!(incremental_state.0[0].session_id, "sess-matched");
    assert_eq!(incremental_state.0[0].pr_number, 10);

    let wrapped_dek: Vec<u8> = {
        let db = pool.get().await.unwrap();
        db.query_one(
            "SELECT wrapped_dek FROM projects WHERE id = $1",
            &[&enabled.project.project_id],
        )
        .await
        .unwrap()
        .get(0)
    };
    assert!(
        correlate_project_lineage(
            &state,
            &owner.tenant_id,
            false,
            &enabled.project.project_id,
            &wrapped_dek,
        )
        .await
        .is_ok()
    );

    let full_state = snapshot(pool, enabled.project.project_id).await;
    assert_eq!(incremental_state, full_state);
}
