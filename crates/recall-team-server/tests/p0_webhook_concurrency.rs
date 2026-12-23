use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db_pool};
use recall_team_server::forge::GitHubApp;
use recall_team_server::lineage::correlate_project_lineage;
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use sha2::Sha256;
use team_proto::api::{
    CreateGroupRequest, EnableProjectRequest, EnableProjectResponse, IngestBatchRequest,
    IngestEventPayload, IngestSessionPayload, Visibility,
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
async fn concurrent_push_and_pr_webhooks_converge_without_unique_violation() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("crace_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = pool.get().await.unwrap();
        provision_owner_db(&client, "Acme Race", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let secret = b"race-webhook-secret".to_vec();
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
    let app = build_router(state.clone());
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
            repo_remote: "github.com/acme/race-repo".into(),
            aliases: Vec::new(),
            visibility: Some(Visibility::Private),
        },
    )
    .await;
    assert_eq!(st, 200);
    let enabled: EnableProjectResponse = serde_json::from_str(&txt).unwrap();

    let now = now_ms();
    let head_sha = "cccc1111dddd2222eeee3333ffff444400001111";
    let (st, _) = post_json(
        format!("{base_url}/v1/sessions/ingest"),
        Some(owner.admin_token.clone()),
        IngestBatchRequest {
            repo_remote: "github.com/acme/race-repo".into(),
            sessions: vec![IngestSessionPayload {
                session_id: "sess-race-1".into(),
                source: "codex".into(),
                source_id: "src-race-1".into(),
                title: "Concurrent webhook race".into(),
                summary: None,
                repo_remote: Some("github.com/acme/race-repo".into()),
                started_at: now - 120_000,
                updated_at: Some(now - 30_000),
                git_branch: Some("feat/race-fix".into()),
                head_commit: Some(head_sha.into()),
                local_only: false,
                is_merged_pr: false,
                outcome_badge: None,
                web_url: None,
                messages: vec![TeamMessage {
                    seq: 1,
                    role: "user".into(),
                    content: "Fix race".into(),
                    timestamp: None,
                }],
                events: vec![IngestEventPayload {
                    seq: 1,
                    kind: "file_write".into(),
                    target: Some("src/race.rs".into()),
                    files: vec!["src/race.rs".into()],
                }],
            }],
        },
    )
    .await;
    assert_eq!(st, 200);

    let push_body = serde_json::json!({
        "ref": "refs/heads/feat/race-fix",
        "repository": {
            "full_name": "acme/race-repo",
            "html_url": "https://github.com/acme/race-repo",
            "default_branch": "main"
        },
        "commits": [{
            "id": head_sha,
            "message": "fix concurrent race",
            "added": [],
            "modified": ["src/race.rs"],
            "removed": []
        }]
    })
    .to_string();
    let pr_body = serde_json::json!({
        "action": "closed",
        "repository": {
            "full_name": "acme/race-repo",
            "html_url": "https://github.com/acme/race-repo",
            "default_branch": "main"
        },
        "pull_request": {
            "number": 99,
            "title": "Fix concurrent race",
            "state": "closed",
            "merged": true,
            "html_url": "https://github.com/acme/race-repo/pull/99",
            "merge_commit_sha": "9999aaaabbbbccccddddeeeeffff000011112222",
            "head": { "ref": "feat/race-fix", "sha": head_sha },
            "base": { "ref": "main", "sha": "0000000000000000000000000000000000000000" },
            "changed_files_paths": ["src/race.rs"]
        }
    })
    .to_string();

    let mut handles = Vec::new();
    for i in 0..8 {
        let url = format!("{base_url}/v1/webhooks/github");
        let sec = secret.clone();
        let (event, body) = if i % 2 == 0 {
            ("push", push_body.clone())
        } else {
            ("pull_request", pr_body.clone())
        };
        handles.push(tokio::spawn(async move {
            post_webhook(url, sec, event, body).await
        }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap(), 200);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let db = pool.get().await.unwrap();
        let pending: i64 = db
            .query_one(
                "SELECT COUNT(*) FROM webhook_lineage_jobs
                 WHERE project_id = $1 AND status IN ('pending', 'running')",
                &[&enabled.project.project_id],
            )
            .await
            .unwrap()
            .get(0);
        if pending == 0 || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let snapshot = |pool: recall_team_server::db::DbPool, project_id: String| async move {
        let db = pool.get().await.unwrap();
        let links: Vec<(String, i64, String, i32)> = db
            .query(
                "SELECT session_id, pr_number, confidence_tier, confidence_score
                 FROM session_lineage_links
                 WHERE project_id = $1
                 ORDER BY session_id ASC, pr_number ASC",
                &[&project_id],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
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
        let badge: Option<String> = db
            .query_one(
                "SELECT outcome_badge FROM sessions WHERE project_id = $1 AND session_id = 'sess-race-1'",
                &[&project_id],
            )
            .await
            .unwrap()
            .get(0);
        (links, commits, badge)
    };

    let after_concurrent = snapshot(pool.clone(), enabled.project.project_id.clone()).await;
    assert_eq!(after_concurrent.2.as_deref(), Some("Merged in PR #99"));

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
    let after_full = snapshot(pool, enabled.project.project_id).await;
    assert_eq!(after_concurrent, after_full);
}
