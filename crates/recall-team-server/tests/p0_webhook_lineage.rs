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

#[allow(clippy::too_many_arguments)]
fn make_session(
    session_id: &str,
    source: &str,
    title: &str,
    started_at: i64,
    updated_at: i64,
    branch: &str,
    head_commit: Option<&str>,
    content: &str,
    events: Vec<IngestEventPayload>,
) -> IngestSessionPayload {
    IngestSessionPayload {
        session_id: session_id.into(),
        source: source.into(),
        source_id: format!("src-{session_id}"),
        title: title.into(),
        summary: None,
        repo_remote: Some("github.com/acme/scoped-repo".into()),
        started_at,
        updated_at: Some(updated_at),
        git_branch: Some(branch.into()),
        head_commit: head_commit.map(str::to_string),
        local_only: false,
        is_merged_pr: false,
        outcome_badge: None,
        web_url: None,
        messages: vec![TeamMessage {
            seq: 1,
            role: "user".into(),
            content: content.into(),
            timestamp: None,
        }],
        events,
    }
}

fn ev(kind: &str, target: &str, files: &[&str]) -> IngestEventPayload {
    IngestEventPayload {
        seq: 1,
        kind: kind.into(),
        target: Some(target.into()),
        files: files.iter().map(|f| (*f).into()).collect(),
    }
}

#[tokio::test]
async fn scoped_webhook_lineage_matches_full_project_lineage_across_reverts_and_stale_branches() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("scw_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = pool.get().await.unwrap();
        provision_owner_db(&client, "Acme Scoped", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let secret = b"scoped-webhook-secret".to_vec();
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
            repo_remote: "git@github.com:acme/scoped-repo.git".into(),
            aliases: Vec::new(),
            visibility: Some(Visibility::Private),
        },
    )
    .await;
    assert_eq!(st, 200);
    let enabled: EnableProjectResponse = serde_json::from_str(&txt).unwrap();

    let now = now_ms();
    let day = 86_400_000i64;
    let pr7_opened_ms = 1_792_058_400_000i64;
    let sessions = vec![
        make_session(
            "sess-old-bystander",
            "codex",
            "Historical unrelated session",
            now - 120 * day,
            now - 120 * day + 60_000,
            "main",
            None,
            "Old maintenance work",
            vec![],
        ),
        make_session(
            "sess-stale-abandoned",
            "codex",
            "Abandoned experiment",
            now - 12 * day,
            now - 10 * day,
            "feat/abandoned-exp",
            None,
            "Try alternative cache",
            vec![],
        ),
        make_session(
            "sess-old-pr-7",
            "claude-code",
            "Ship billing retry",
            now - 60 * day,
            now - 60 * day + 60_000,
            "feat/billing-retry",
            Some("aaaa1111bbbb2222cccc3333dddd4444eeee5555"),
            "Add billing retry backoff",
            vec![ev("file_write", "src/billing.rs", &["src/billing.rs"])],
        ),
        make_session(
            "sess-squash-20",
            "codex",
            "Harden auth middleware",
            now - 300_000,
            now - 60_000,
            "feat/auth-mw",
            Some("bbbb1111cccc2222dddd3333eeee4444ffff5555"),
            "Tighten auth middleware checks",
            vec![ev("file_write", "src/auth.rs", &["src/auth.rs"])],
        ),
        make_session(
            "sess-direct-obs-20",
            "antigravity",
            "Review PR 20 from distant date",
            now - 90 * day,
            now - 90 * day + 60_000,
            "main",
            None,
            "Inspect pull request",
            vec![ev(
                "tool_call",
                "https://github.com/acme/scoped-repo/pull/20",
                &[],
            )],
        ),
        make_session(
            "sess-direct-obs-sha40",
            "codex",
            "Inspect full 40-char merge sha from distant date",
            now - 95 * day,
            now - 95 * day + 60_000,
            "main",
            None,
            "Check merge commit",
            vec![ev(
                "command",
                "git show 2020111120202222202033332020444420205555",
                &[],
            )],
        ),
        make_session(
            "sess-direct-obs-sha10",
            "codex",
            "Inspect 10-char head sha from distant date",
            now - 96 * day,
            now - 96 * day + 60_000,
            "main",
            None,
            "Check short head sha",
            vec![ev("command", "git diff bbbb1111cc", &[])],
        ),
        make_session(
            "sess-direct-obs-pr-7",
            "codex",
            "Inspect single-digit PR path from distant date",
            now - 110 * day,
            now - 110 * day + 60_000,
            "main",
            None,
            "Check single digit PR",
            vec![ev("tool_call", "/pull/7", &[])],
        ),
        make_session(
            "sess-stale-release-v2",
            "codex",
            "Stale session on non-default release branch",
            now - 15 * day,
            now - 11 * day,
            "release/v2",
            None,
            "Prepare release v2 notes",
            vec![],
        ),
        make_session(
            "sess-pr7-persisted-window",
            "codex",
            "Touch billing late-added file within persisted PR 7 window",
            pr7_opened_ms - 5 * day,
            pr7_opened_ms - 4 * day,
            "main",
            None,
            "Add billing webhook helper",
            vec![ev(
                "file_write",
                "src/billing_extra.rs",
                &["src/billing_extra.rs"],
            )],
        ),
    ];

    let (st, _) = post_json(
        format!("{base_url}/v1/sessions/ingest"),
        Some(owner.admin_token.clone()),
        IngestBatchRequest {
            repo_remote: "github.com/acme/scoped-repo".into(),
            sessions,
        },
    )
    .await;
    assert_eq!(st, 200);

    let wh_url = format!("{base_url}/v1/webhooks/github");
    let repo = serde_json::json!({
        "full_name": "acme/scoped-repo",
        "html_url": "https://github.com/acme/scoped-repo",
        "default_branch": "main"
    });
    let zero_sha = "0000000000000000000000000000000000000000";
    let webhooks = [
        (
            "pull_request",
            serde_json::json!({
                "action": "closed",
                "repository": repo,
                "pull_request": {
                    "number": 7,
                    "title": "Add billing retry",
                    "state": "closed",
                    "merged": true,
                    "html_url": "https://github.com/acme/scoped-repo/pull/7",
                    "created_at": "2026-10-15T10:00:00Z",
                    "updated_at": "2026-10-15T11:00:00Z",
                    "merged_at": "2026-10-15T11:00:00Z",
                    "merge_commit_sha": "7777111177772222777733337777444477775555",
                    "head": { "ref": "feat/billing-retry", "sha": "aaaa1111bbbb2222cccc3333dddd4444eeee5555" },
                    "base": { "ref": "main", "sha": zero_sha },
                    "changed_files_paths": ["src/billing.rs"]
                }
            }),
        ),
        (
            "pull_request",
            serde_json::json!({
                "action": "edited",
                "repository": repo,
                "pull_request": {
                    "number": 7,
                    "title": "Add billing retry",
                    "state": "closed",
                    "merged": true,
                    "updated_at": "2026-10-15T12:00:00Z",
                    "merged_at": "2026-10-15T11:00:00Z",
                    "merge_commit_sha": "7777111177772222777733337777444477775555",
                    "head": { "ref": "feat/billing-retry", "sha": "aaaa1111bbbb2222cccc3333dddd4444eeee5555" },
                    "base": { "ref": "main", "sha": zero_sha },
                    "changed_files_paths": ["src/billing_extra.rs"]
                }
            }),
        ),
        (
            "pull_request",
            serde_json::json!({
                "action": "opened",
                "repository": repo,
                "pull_request": {
                    "number": 22,
                    "title": "Backport fix to release v2",
                    "state": "open",
                    "merged": false,
                    "html_url": "https://github.com/acme/scoped-repo/pull/22",
                    "head": { "ref": "fix/release-backport", "sha": "2222aaaa2222bbbb2222cccc2222dddd2222eeee" },
                    "base": { "ref": "release/v2", "sha": zero_sha },
                    "changed_files_paths": ["src/release.rs"]
                }
            }),
        ),
        (
            "push",
            serde_json::json!({
                "ref": "refs/heads/feat/auth-mw",
                "repository": repo,
                "commits": [{
                    "id": "bbbb1111cccc2222dddd3333eeee4444ffff5555",
                    "message": "harden auth mw",
                    "added": [],
                    "modified": ["src/auth.rs"],
                    "removed": []
                }]
            }),
        ),
        (
            "pull_request",
            serde_json::json!({
                "action": "closed",
                "repository": repo,
                "pull_request": {
                    "number": 20,
                    "title": "Harden auth middleware",
                    "state": "closed",
                    "merged": true,
                    "html_url": "https://github.com/acme/scoped-repo/pull/20",
                    "merge_commit_sha": "2020111120202222202033332020444420205555",
                    "head": { "ref": "feat/auth-mw", "sha": "bbbb1111cccc2222dddd3333eeee4444ffff5555" },
                    "base": { "ref": "main", "sha": zero_sha },
                    "changed_files_paths": ["src/auth.rs"]
                }
            }),
        ),
        (
            "pull_request",
            serde_json::json!({
                "action": "closed",
                "repository": repo,
                "pull_request": {
                    "number": 21,
                    "title": "Revert \"Add billing retry\"",
                    "body": "Reverts #7",
                    "state": "closed",
                    "merged": true,
                    "html_url": "https://github.com/acme/scoped-repo/pull/21",
                    "merge_commit_sha": "2121111121212222212133332121444421215555",
                    "head": { "ref": "revert-7-billing-retry", "sha": "9999111199992222999933339999444499995555" },
                    "base": { "ref": "main", "sha": zero_sha }
                }
            }),
        ),
        (
            "push",
            serde_json::json!({
                "ref": "refs/heads/main",
                "repository": repo,
                "commits": [{
                    "id": "8888111188882222888833338888444488885555",
                    "message": "Revert \"Harden auth middleware\"\n\nThis reverts commit 2020111120202222202033332020444420205555.",
                    "added": [],
                    "modified": ["src/auth.rs"],
                    "removed": []
                }]
            }),
        ),
    ];
    for (event, payload) in webhooks {
        assert_eq!(
            post_webhook(wh_url.clone(), secret.clone(), event, payload.to_string()).await,
            200
        );
    }
    let dl = tokio::time::Instant::now() + Duration::from_secs(5);
    while pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT COUNT(*) FROM webhook_lineage_jobs WHERE project_id = $1 AND status = 'pending'",
            &[&enabled.project.project_id],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
        > 0
    {
        assert!(tokio::time::Instant::now() < dl, "jobs pending");
        tokio::time::sleep(Duration::from_millis(25)).await;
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

    let scoped_state = snapshot(pool.clone(), enabled.project.project_id.clone()).await;
    let badges: std::collections::BTreeMap<String, Option<String>> = scoped_state
        .2
        .iter()
        .map(|(sid, badge, _)| (sid.clone(), badge.clone()))
        .collect();
    let pr7_badge = Some("Merged in PR #7 (Superseded by PR #21)");
    let pr20_badge = Some("Merged in PR #20 (Superseded by revert commit)");
    let stale_badge = Some("Uncommitted / Abandoned");
    for (sid, expected) in [
        ("sess-old-pr-7", pr7_badge),
        ("sess-squash-20", pr20_badge),
        ("sess-direct-obs-20", pr20_badge),
        ("sess-direct-obs-sha40", pr20_badge),
        ("sess-direct-obs-sha10", pr20_badge),
        ("sess-direct-obs-pr-7", pr7_badge),
        ("sess-pr7-persisted-window", pr7_badge),
        ("sess-stale-release-v2", stale_badge),
        ("sess-stale-abandoned", stale_badge),
        ("sess-old-bystander", None),
    ] {
        assert_eq!(
            badges.get(sid).and_then(|b| b.as_deref()),
            expected,
            "{sid}"
        );
    }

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
    assert_eq!(scoped_state, full_state);
}
