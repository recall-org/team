use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db, connect_db_pool};
use recall_team_server::forge::GitHubApp;
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use serde_json::json;
use sha2::Sha256;
use team_proto::api::{
    ActivateInviteRequest, ActivateInviteResponse, CommitLineageResponse, CreateGroupRequest,
    EnableProjectRequest, EnableProjectResponse, IngestBatchRequest, IngestBatchResponse,
    IngestEventPayload, IngestSessionPayload, InviteUserRequest, InviteUserResponse,
    LineageConfidenceTier, PullRequestLineageResponse, Role, SetTenantForgeRequest,
    SetTenantForgeResponse, Visibility,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;
use uuid::Uuid;

fn test_db_url() -> Option<String> {
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ if std::env::var("CI").is_ok() => panic!("TEST_DATABASE_URL must be set in CI"),
        _ => None,
    }
}

fn sign_webhook(secret: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

async fn post_json<Req: serde::Serialize + Send + 'static>(
    url: String,
    token: Option<String>,
    body: Req,
) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let mut req = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent()
            .post(&url);
        if let Some(t) = token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        let mut r = req.send_json(body).unwrap();
        (r.status().as_u16(), r.body_mut().read_to_string().unwrap())
    })
    .await
    .unwrap()
}

async fn post_webhook(
    url: String,
    event: &str,
    delivery: &str,
    sig: String,
    payload: serde_json::Value,
) -> (u16, String) {
    let (ev, dl, bytes) = (
        event.to_string(),
        delivery.to_string(),
        serde_json::to_vec(&payload).unwrap(),
    );
    tokio::task::spawn_blocking(move || {
        let mut r = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent()
            .post(&url)
            .header("Content-Type", "application/json")
            .header("X-GitHub-Event", &ev)
            .header("X-GitHub-Delivery", &dl)
            .header("X-Hub-Signature-256", &sig)
            .send(bytes.as_slice())
            .unwrap();
        (r.status().as_u16(), r.body_mut().read_to_string().unwrap())
    })
    .await
    .unwrap()
}

async fn get_http(url: String, token: &str) -> (u16, String) {
    let tok = token.to_string();
    tokio::task::spawn_blocking(move || {
        let mut r = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent()
            .get(&url)
            .header("Authorization", &format!("Bearer {tok}"))
            .call()
            .unwrap();
        (r.status().as_u16(), r.body_mut().read_to_string().unwrap())
    })
    .await
    .unwrap()
}

fn make_session(
    session_id: &str,
    started_secs: i64,
    branch: Option<&str>,
    head_commit: Option<&str>,
    content: &str,
    files: &[&str],
) -> IngestSessionPayload {
    let events = if files.is_empty() {
        vec![]
    } else {
        vec![IngestEventPayload {
            seq: 1,
            kind: "file_write".into(),
            target: Some(files[0].into()),
            files: files.iter().map(|f| (*f).into()).collect(),
        }]
    };
    IngestSessionPayload {
        session_id: session_id.into(),
        source: "codex".into(),
        source_id: format!("src-{session_id}"),
        title: format!("Session {session_id}"),
        summary: None,
        repo_remote: Some("github.com/acme/payments".into()),
        started_at: started_secs,
        updated_at: Some(started_secs + 60),
        git_branch: branch.map(str::to_string),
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

#[tokio::test]
async fn m4_generic_branch_post_merge_sha_and_d5_merged_asset_guards() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("m4g_{}", Uuid::new_v4().simple());
    let db = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = db.get().await.unwrap();
        provision_owner_db(&client, "Acme Guards", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let github_app = Arc::new(GitHubApp::new(b"global-secret-123".to_vec()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let state = AppState::with_options(
        db,
        kms,
        Duration::from_secs(300),
        Some(github_app),
        Some(base_url.clone()),
    )
    .unwrap();
    let app = build_router(state);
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

    let (st, forge_body) = post_json(
        format!("{base_url}/v1/admin/tenant/forge"),
        Some(owner.admin_token.clone()),
        SetTenantForgeRequest {
            webhook_secret: "tenant-webhook-secret".into(),
        },
    )
    .await;
    assert_eq!(st, 200);
    let forge: SetTenantForgeResponse = serde_json::from_str(&forge_body).unwrap();

    let mut tokens = Vec::new();
    for (email, role) in [
        ("alice@acme.io", Role::Developer),
        ("bob@acme.io", Role::Developer),
    ] {
        let (st, body) = post_json(
            format!("{base_url}/v1/admin/invites"),
            Some(owner.admin_token.clone()),
            InviteUserRequest {
                email: email.into(),
                tenant_role: None,
                group_prefix: Some("github.com/acme".into()),
                group_role: Some(role),
                ttl_hours: Some(24),
            },
        )
        .await;
        assert_eq!(st, 200);
        let inv: InviteUserResponse = serde_json::from_str(&body).unwrap();
        let (st, act) = post_json(
            format!("{base_url}/v1/auth/activate"),
            None,
            ActivateInviteRequest {
                invite_code: inv.invite_code,
            },
        )
        .await;
        assert_eq!(st, 200);
        tokens.push(
            serde_json::from_str::<ActivateInviteResponse>(&act)
                .unwrap()
                .token,
        );
    }
    let (alice_token, bob_token) = (&tokens[0], &tokens[1]);

    let (st, en_body) = post_json(
        format!("{base_url}/v1/projects/enable"),
        Some(alice_token.clone()),
        EnableProjectRequest {
            repo_remote: "git@github.com:acme/payments.git".into(),
            aliases: vec![],
            visibility: Some(Visibility::Private),
        },
    )
    .await;
    assert_eq!(st, 200);
    let project_id = serde_json::from_str::<EnableProjectResponse>(&en_body)
        .unwrap()
        .project
        .project_id;

    let started_secs = now_ms() / 1000 - 300;
    let head_sha = "cccc3333dddd4444eeee5555ffff666600001111";
    let squash_sha = "9999888877776666555544443333222211110000";

    let mut bystander_main = make_session(
        "sess-bystander-main",
        started_secs,
        Some("main"),
        Some(squash_sha),
        "bystander main docs",
        &[],
    );
    bystander_main.is_merged_pr = true;
    bystander_main.outcome_badge = Some("Spoofed".into());

    let (st, _) = post_json(
        format!("{base_url}/v1/sessions/ingest"),
        Some(alice_token.clone()),
        IngestBatchRequest {
            repo_remote: "github.com/acme/payments".into(),
            sessions: vec![
                make_session(
                    "sess-feat-42",
                    started_secs,
                    Some("feat/idempotency"),
                    Some(head_sha),
                    "implement idempotency",
                    &["src/ledger.rs", "src/retry.rs"],
                ),
                bystander_main,
                make_session(
                    "sess-bystander-dev",
                    started_secs,
                    Some("develop"),
                    Some(head_sha),
                    "bystander develop docs",
                    &[],
                ),
                make_session(
                    "sess-post-merge",
                    started_secs,
                    Some("feat/followup"),
                    Some(squash_sha),
                    "post-merge follow up on ledger",
                    &["src/ledger.rs"],
                ),
                make_session(
                    "sess-legacy-false-lock",
                    started_secs,
                    Some("main"),
                    None,
                    "legacy falsely locked session",
                    &[],
                ),
            ],
        },
    )
    .await;
    assert_eq!(st, 200);

    let inspect_db = connect_db(&db_url, Some(&schema)).await.unwrap();
    let old_ingested = now_ms() - 10 * 86_400_000;
    inspect_db
        .execute(
            "UPDATE sessions
             SET is_merged_pr = TRUE, outcome_badge = 'Merged in PR #42', ingested_at_ms = $1
             WHERE project_id = $2 AND session_id = 'sess-legacy-false-lock'",
            &[&old_ingested, &project_id],
        )
        .await
        .unwrap();

    let hook_url = format!("{base_url}{}", forge.webhook_path);
    let pr42 = json!({
        "action": "closed",
        "pull_request": {
            "number": 42, "title": "feat: add idempotency", "state": "closed", "merged": true,
            "head": {"ref": "feat/idempotency", "sha": head_sha},
            "base": {"ref": "main", "sha": "0000111122223333444455556666777788889999"},
            "merge_commit_sha": squash_sha,
            "changed_files_paths": ["src/ledger.rs", "src/retry.rs"],
            "html_url": "https://github.com/acme/payments/pull/42"
        },
        "repository": {"full_name": "acme/payments", "html_url": "https://github.com/acme/payments", "default_branch": "main"}
    });
    let (st, _) = post_webhook(
        hook_url,
        "pull_request",
        "deliv-pr-42-guards",
        sign_webhook("tenant-webhook-secret", &serde_json::to_vec(&pr42).unwrap()),
        pr42,
    )
    .await;
    assert_eq!(st, 200);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let pending: i64 = inspect_db
            .query_one(
                "SELECT COUNT(*) FROM webhook_lineage_jobs
                 WHERE project_id = $1 AND status IN ('pending', 'running')",
                &[&project_id],
            )
            .await
            .unwrap()
            .get(0);
        if pending == 0 || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let (st, pr_body) = get_http(
        format!("{base_url}/v1/projects/{project_id}/pulls/42/lineage"),
        bob_token,
    )
    .await;
    assert_eq!(st, 200);
    let pr_lin: PullRequestLineageResponse = serde_json::from_str(&pr_body).unwrap();
    assert!(
        !pr_lin
            .sessions
            .iter()
            .any(|s| s.session_id == "sess-bystander-main"
                || s.session_id == "sess-bystander-dev"
                || s.session_id == "sess-legacy-false-lock")
    );
    let post_merge = pr_lin
        .sessions
        .iter()
        .find(|s| s.session_id == "sess-post-merge");
    assert!(
        post_merge.is_none_or(|s| s.confidence_tier != LineageConfidenceTier::ExactSha),
        "merge_commit_sha must not promote post-merge branch to ExactSha: {post_merge:?}"
    );

    let (st, commit_body) = get_http(
        format!("{base_url}/v1/commits/{}/lineage", &squash_sha[..12]),
        bob_token,
    )
    .await;
    assert_eq!(st, 200);
    let commit_lin: CommitLineageResponse = serde_json::from_str(&commit_body).unwrap();
    assert!(
        !commit_lin
            .sessions
            .iter()
            .any(|s| s.session_id == "sess-bystander-main")
    );

    let legacy_row = inspect_db
        .query_one(
            "SELECT is_merged_pr, outcome_badge FROM sessions
             WHERE project_id = $1 AND session_id = 'sess-legacy-false-lock'",
            &[&project_id],
        )
        .await
        .unwrap();
    assert!(!legacy_row.get::<_, bool>(0));
    assert_eq!(legacy_row.get::<_, Option<String>>(1), None);

    let (st, _) = post_json(
        format!("{base_url}/v1/query"),
        Some(alice_token.clone()),
        TeamQueryRequest::RetractSession {
            session_id: "sess-legacy-false-lock".into(),
        },
    )
    .await;
    assert_eq!(st, 200);
    let legacy_remaining: i64 = inspect_db
        .query_one(
            "SELECT COUNT(*) FROM sessions WHERE project_id = $1 AND session_id = 'sess-legacy-false-lock'",
            &[&project_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(legacy_remaining, 0);

    inspect_db
        .execute(
            "UPDATE sessions SET ingested_at_ms = $1
             WHERE project_id = $2 AND session_id = 'sess-feat-42'",
            &[&old_ingested, &project_id],
        )
        .await
        .unwrap();

    let (st, strip_body) = post_json(
        format!("{base_url}/v1/sessions/ingest"),
        Some(alice_token.clone()),
        IngestBatchRequest {
            repo_remote: "github.com/acme/payments".into(),
            sessions: vec![make_session(
                "sess-feat-42",
                started_secs,
                Some("main"),
                None,
                "attempted strip",
                &[],
            )],
        },
    )
    .await;
    assert_eq!(st, 200);
    let strip_resp: IngestBatchResponse = serde_json::from_str(&strip_body).unwrap();
    assert_eq!(strip_resp.accepted, 0);
    assert_eq!(strip_resp.skipped_retracted, 1);

    let (st, _) = post_json(
        format!("{base_url}/v1/query"),
        Some(alice_token.clone()),
        TeamQueryRequest::RetractSession {
            session_id: "sess-feat-42".into(),
        },
    )
    .await;
    assert_eq!(st, 200);
    let feat_row = inspect_db
        .query_one(
            "SELECT is_merged_pr, retract_state FROM sessions
             WHERE project_id = $1 AND session_id = 'sess-feat-42'",
            &[&project_id],
        )
        .await
        .unwrap();
    assert!(feat_row.get::<_, bool>(0));
    assert_eq!(feat_row.get::<_, String>(1), "pending_maintainer_delete");

    let (st, q_body) = post_json(
        format!("{base_url}/v1/query"),
        Some(bob_token.clone()),
        TeamQueryRequest::SearchSessions {
            query: "bystander main docs".into(),
            repo_remote: Some("github.com/acme/payments".into()),
            source: None,
            limit: Some(10),
        },
    )
    .await;
    assert_eq!(st, 200);
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&q_body).unwrap() else {
        panic!("expected hits");
    };
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].outcome_badge, None);
}
