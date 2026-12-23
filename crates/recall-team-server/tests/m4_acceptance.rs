use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db_pool};
use recall_team_server::forge::GitHubApp;
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use serde_json::json;
use sha2::Sha256;
use team_proto::api::{
    ActivateInviteRequest, ActivateInviteResponse, CommitLineageResponse, CreateGroupRequest,
    EnableProjectRequest, EnableProjectResponse, IngestBatchRequest, IngestEventPayload,
    IngestSessionPayload, InviteUserRequest, InviteUserResponse, LineageConfidenceTier,
    PullRequestLineageResponse, Role, SetTenantForgeRequest, SetTenantForgeResponse, Visibility,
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
    sig: Option<String>,
    payload: serde_json::Value,
) -> (u16, String) {
    let (ev, dl, bytes) = (
        event.to_string(),
        delivery.to_string(),
        serde_json::to_vec(&payload).unwrap(),
    );
    tokio::task::spawn_blocking(move || {
        let mut req = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent()
            .post(&url)
            .header("Content-Type", "application/json")
            .header("X-GitHub-Event", &ev)
            .header("X-GitHub-Delivery", &dl);
        if let Some(s) = sig {
            req = req.header("X-Hub-Signature-256", &s);
        }
        let mut r = req.send(bytes.as_slice()).unwrap();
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

#[tokio::test]
async fn m4_squash_merge_revert_and_rbac_lineage_isolation() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("m4a_{}", Uuid::new_v4().simple());
    let db = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = db.get().await.unwrap();
        provision_owner_db(&client, "Acme Lineage", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let github_app = Arc::new(GitHubApp::new(b"global-secret-123".to_vec()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let inspect_pool = db.clone();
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
    assert_eq!(
        forge.webhook_path,
        format!("/v1/webhooks/github/{}", owner.tenant_id)
    );

    let mut tokens = Vec::new();
    for (email, group, role) in [
        (
            "alice@acme.io",
            Some("github.com/acme"),
            Some(Role::Developer),
        ),
        (
            "bob@acme.io",
            Some("github.com/acme"),
            Some(Role::Developer),
        ),
        ("outsider@acme.io", None, None),
    ] {
        let (st, body) = post_json(
            format!("{base_url}/v1/admin/invites"),
            Some(owner.admin_token.clone()),
            InviteUserRequest {
                email: email.into(),
                tenant_role: None,
                group_prefix: group.map(str::to_string),
                group_role: role,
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
    let (alice_token, bob_token, outsider_token) = (&tokens[0], &tokens[1], &tokens[2]);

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
    let (st, _) = post_json(
        format!("{base_url}/v1/sessions/ingest"),
        Some(alice_token.clone()),
        IngestBatchRequest {
            repo_remote: "github.com/acme/payments".into(),
            sessions: vec![IngestSessionPayload {
                session_id: "sess-squash-42".into(),
                source: "codex".into(),
                source_id: "src-42".into(),
                title: "Implement idempotency ledger".into(),
                summary: Some("Added ledger lock and retry guard".into()),
                repo_remote: Some("github.com/acme/payments".into()),
                started_at: started_secs,
                updated_at: Some(started_secs + 120),
                git_branch: Some("feat/idempotency".into()),
                head_commit: Some("aaaa1111bbbb2222cccc3333dddd4444eeee5555".into()),
                local_only: false,
                is_merged_pr: false,
                outcome_badge: None,
                web_url: None,
                messages: vec![TeamMessage {
                    seq: 1,
                    role: "user".into(),
                    content: "Make payment settlement idempotent".into(),
                    timestamp: None,
                }],
                events: vec![IngestEventPayload {
                    seq: 1,
                    kind: "file_write".into(),
                    target: Some("src/ledger.rs".into()),
                    files: vec!["src/ledger.rs".into(), "src/retry.rs".into()],
                }],
            }],
        },
    )
    .await;
    assert_eq!(st, 200);

    let hook_url = format!("{base_url}{}", forge.webhook_path);
    let (st, _) = post_webhook(
        hook_url.clone(),
        "ping",
        "deliv-bad",
        Some("sha256=deadbeef".into()),
        json!({"zen": "tampered"}),
    )
    .await;
    assert_eq!(st, 401);

    let push_payload = json!({
        "ref": "refs/heads/feat/idempotency",
        "repository": {"full_name": "acme/payments", "html_url": "https://github.com/acme/payments", "default_branch": "main"},
        "commits": [{"id": "bbbb2222cccc3333dddd4444eeee5555ffff6666", "message": "wip", "added": ["src/ledger.rs"], "modified": ["src/retry.rs"], "removed": []}]
    });
    let (st, _) = post_webhook(
        hook_url.clone(),
        "push",
        "deliv-push-1",
        Some(sign_webhook(
            "tenant-webhook-secret",
            &serde_json::to_vec(&push_payload).unwrap(),
        )),
        push_payload,
    )
    .await;
    assert_eq!(st, 200);

    let squash_sha = "9999888877776666555544443333222211110000";
    let pr42 = json!({
        "action": "closed",
        "pull_request": {
            "number": 42, "title": "feat: add idempotency ledger", "state": "closed", "merged": true,
            "head": {"ref": "feat/idempotency", "sha": "cccc3333dddd4444eeee5555ffff666600001111"},
            "base": {"ref": "main", "sha": "0000111122223333444455556666777788889999"},
            "merge_commit_sha": squash_sha,
            "html_url": "https://github.com/acme/payments/pull/42"
        },
        "repository": {"full_name": "acme/payments", "html_url": "https://github.com/acme/payments", "default_branch": "main"}
    });
    let (st, _) = post_webhook(
        hook_url.clone(),
        "pull_request",
        "deliv-pr-42",
        Some(sign_webhook(
            "tenant-webhook-secret",
            &serde_json::to_vec(&pr42).unwrap(),
        )),
        pr42,
    )
    .await;
    assert_eq!(st, 200);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let pr_lin: PullRequestLineageResponse = loop {
        let (st, lin_body) = get_http(
            format!("{base_url}/v1/projects/{project_id}/pulls/42/lineage"),
            bob_token,
        )
        .await;
        assert_eq!(st, 200);
        let parsed: PullRequestLineageResponse = serde_json::from_str(&lin_body).unwrap();
        if !parsed.sessions.is_empty() || tokio::time::Instant::now() >= deadline {
            break parsed;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(pr_lin.sessions.len(), 1);
    assert_eq!(
        pr_lin.sessions[0].confidence_tier,
        LineageConfidenceTier::BranchAndFiles
    );
    assert_eq!(
        pr_lin.sessions[0].outcome_badge.as_deref(),
        Some("Merged in PR #42")
    );

    let (st, commit_body) = get_http(
        format!("{base_url}/v1/commits/{}/lineage", &squash_sha[..12]),
        bob_token,
    )
    .await;
    assert_eq!(st, 200);
    let commit_lin: CommitLineageResponse = serde_json::from_str(&commit_body).unwrap();
    assert_eq!(commit_lin.pull_requests.len(), 1);
    assert_eq!(commit_lin.sessions.len(), 1);

    let (st, _) = get_http(
        format!("{base_url}/v1/projects/{project_id}/pulls/42/lineage"),
        outsider_token,
    )
    .await;
    assert_eq!(st, 404);
    let (st, out_body) = get_http(
        format!("{base_url}/v1/commits/{}/lineage", &squash_sha[..12]),
        outsider_token,
    )
    .await;
    assert_eq!(st, 200);
    let out_lin: CommitLineageResponse = serde_json::from_str(&out_body).unwrap();
    assert!(out_lin.pull_requests.is_empty() && out_lin.sessions.is_empty());

    let pr43 = json!({
        "action": "closed",
        "pull_request": {
            "number": 43, "title": "Revert \"feat: add idempotency ledger\"", "state": "closed", "merged": true,
            "body": format!("This reverts commit {squash_sha}."),
            "head": {"ref": "revert-42-feat/idempotency", "sha": "dddd4444eeee5555ffff66660000111122223333"},
            "base": {"ref": "main", "sha": squash_sha},
            "merge_commit_sha": "eeee5555ffff6666000011112222333344445555",
            "html_url": "https://github.com/acme/payments/pull/43"
        },
        "repository": {"full_name": "acme/payments", "html_url": "https://github.com/acme/payments", "default_branch": "main"}
    });
    let (st, _) = post_webhook(
        hook_url,
        "pull_request",
        "deliv-pr-43",
        Some(sign_webhook(
            "tenant-webhook-secret",
            &serde_json::to_vec(&pr43).unwrap(),
        )),
        pr43,
    )
    .await;
    assert_eq!(st, 200);

    let revert_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let pending: i64 = inspect_pool
            .get()
            .await
            .unwrap()
            .query_one(
                "SELECT COUNT(*) FROM webhook_lineage_jobs
                 WHERE project_id = $1 AND status = 'pending'",
                &[&project_id],
            )
            .await
            .unwrap()
            .get(0);
        if pending == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < revert_deadline,
            "PR #43 revert webhook lineage job did not drain in time"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let (st, q_body) = post_json(
        format!("{base_url}/v1/query"),
        Some(bob_token.clone()),
        TeamQueryRequest::SearchSessions {
            query: "idempotency".into(),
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
    assert_eq!(
        hits[0].outcome_badge.as_deref(),
        Some("Merged in PR #42 (Superseded by PR #43)")
    );
}
