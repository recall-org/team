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
    ActivateInviteRequest, ActivateInviteResponse, AdminGroupsResponse, AdminInvitesResponse,
    AdminOverviewResponse, AdminUsersResponse, ApiErrorBody, AuditLogsResponse,
    BrowserSessionResponse, CreateGroupRequest, EnableProjectRequest, EnableProjectResponse,
    IngestBatchRequest, IngestEventPayload, IngestSessionPayload, InviteUserRequest,
    InviteUserResponse, MeResponse, PiiPatternRule, PullRequestLineageResponse,
    RetractSessionResponse, RevokeUserRequest, Role, SessionDetailResponse, SetTenantForgeRequest,
    SetTenantPiiRequest, TenantForgeStatusResponse, TenantPiiResponse, Visibility,
};
use team_proto::federation::TeamMessage;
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

async fn post_cookie_json<Req: serde::Serialize + Send + 'static>(
    url: String,
    cookie: String,
    csrf: Option<String>,
    body: Req,
) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let mut req = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent()
            .post(&url)
            .header("Cookie", &cookie);
        if let Some(c) = csrf {
            req = req.header("X-CSRF-Token", &c);
        }
        let mut r = req.send_json(body).unwrap();
        (r.status().as_u16(), r.body_mut().read_to_string().unwrap())
    })
    .await
    .unwrap()
}

async fn get_http(url: String, token: Option<String>, cookie: Option<String>) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let mut req = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .new_agent()
            .get(&url);
        if let Some(t) = token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        if let Some(c) = cookie {
            req = req.header("Cookie", &c);
        }
        let mut r = req.call().unwrap();
        (r.status().as_u16(), r.body_mut().read_to_string().unwrap())
    })
    .await
    .unwrap()
}

async fn login_with_token(base_url: &str, token: &str) -> (String, BrowserSessionResponse) {
    let url = format!("{base_url}/v1/auth/session");
    let tok = token.to_string();
    tokio::task::spawn_blocking(move || {
        let mut r = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent()
            .post(&url)
            .send_json(json!({ "token": tok }))
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        let sc = r
            .headers()
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .expect("session cookie")
            .to_string();
        assert!(sc.contains("HttpOnly"));
        assert!(sc.contains("SameSite=Lax"));
        assert!(sc.contains("Path=/;"));
        let cookie = sc.split(';').next().unwrap_or("").trim().to_string();
        let body = r.body_mut().read_to_string().unwrap();
        let parsed: BrowserSessionResponse = serde_json::from_str(&body).unwrap();
        (cookie, parsed)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn m4_json_viewer_audit_csrf_retract_admin_apis_and_instant_revoke() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("m4w_{}", Uuid::new_v4().simple());
    let db = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = db.get().await.unwrap();
        provision_owner_db(&client, "Acme Web", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let github_app = Arc::new(GitHubApp::new(b"web-hook-secret".to_vec()).unwrap());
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

    let mut tokens = Vec::new();
    let mut raw_invite_codes = Vec::new();
    for email in ["alice@acme.io", "bob@acme.io"] {
        let (st, body) = post_json(
            format!("{base_url}/v1/admin/invites"),
            Some(owner.admin_token.clone()),
            InviteUserRequest {
                email: email.into(),
                tenant_role: None,
                group_prefix: Some("github.com/acme".into()),
                group_role: Some(Role::Developer),
                ttl_hours: Some(24),
            },
        )
        .await;
        assert_eq!(st, 200);
        let inv: InviteUserResponse = serde_json::from_str(&body).unwrap();
        raw_invite_codes.push(inv.invite_code.clone());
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

    let (st, me_body) = get_http(
        format!("{base_url}/v1/me"),
        Some(owner.admin_token.clone()),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let owner_me: MeResponse = serde_json::from_str(&me_body).unwrap();
    assert_eq!(owner_me.tenant_id, owner.tenant_id);
    assert!(owner_me.is_admin);

    let (st, en_body) = post_json(
        format!("{base_url}/v1/projects/enable"),
        Some(alice_token.clone()),
        EnableProjectRequest {
            repo_remote: "git@github.com:acme/webdemo.git".into(),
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

    let started = now_ms() / 1000 - 120;
    let (st, _) = post_json(
        format!("{base_url}/v1/sessions/ingest"),
        Some(alice_token.clone()),
        IngestBatchRequest {
            repo_remote: "github.com/acme/webdemo".into(),
            sessions: vec![IngestSessionPayload {
                session_id: "sess-web-1".into(),
                source: "codex".into(),
                source_id: "src-1".into(),
                title: "Web viewer audit test".into(),
                summary: Some("Verify web playback".into()),
                repo_remote: Some("github.com/acme/webdemo".into()),
                started_at: started,
                updated_at: Some(started + 60),
                git_branch: Some("feat/web-audit".into()),
                head_commit: Some("1111222233334444555566667777888899990000".into()),
                local_only: false,
                is_merged_pr: false,
                outcome_badge: None,
                web_url: None,
                messages: vec![TeamMessage {
                    seq: 1,
                    role: "user".into(),
                    content: "Check JSON auth and CSRF on viewer".into(),
                    timestamp: None,
                }],
                events: vec![IngestEventPayload {
                    seq: 1,
                    kind: "file_write".into(),
                    target: Some("src/web.rs".into()),
                    files: vec!["src/web.rs".into()],
                }],
            }],
        },
    )
    .await;
    assert_eq!(st, 200);

    let pr_payload = json!({
        "action": "closed",
        "pull_request": {
            "number": 7, "title": "feat: web audit", "state": "closed", "merged": true,
            "head": {"ref": "feat/web-audit", "sha": "1111222233334444555566667777888899990000"},
            "base": {"ref": "main", "sha": "0000000000000000000000000000000000000001"},
            "merge_commit_sha": "aaaabbbbccccddddeeeeffff0000111122223333",
            "changed_files_paths": ["src/web.rs"]
        },
        "repository": {"full_name": "acme/webdemo", "html_url": "https://github.com/acme/webdemo", "default_branch": "main"}
    });
    let raw = serde_json::to_vec(&pr_payload).unwrap();
    let sig = sign_webhook("web-hook-secret", &raw);
    let hook_url = format!("{base_url}/v1/webhooks/github");
    let st = tokio::task::spawn_blocking(move || {
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent()
            .post(&hook_url)
            .header("Content-Type", "application/json")
            .header("X-GitHub-Event", "pull_request")
            .header("X-GitHub-Delivery", "web-pr-7")
            .header("X-Hub-Signature-256", &sig)
            .send(raw.as_slice())
            .unwrap()
            .status()
            .as_u16()
    })
    .await
    .unwrap();
    assert_eq!(st, 200);

    let wh_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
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
            tokio::time::Instant::now() < wh_deadline,
            "web-pr-7 webhook lineage job did not drain in time"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let (bob_cookie, bob_sess) = login_with_token(&base_url, bob_token).await;
    assert!(!bob_sess.is_admin);

    let (st, _) = get_http(
        format!("{base_url}/v1/admin/overview"),
        None,
        Some(bob_cookie.clone()),
    )
    .await;
    assert_eq!(st, 403);

    let (st, pr_body) = get_http(
        format!("{base_url}/v1/projects/{project_id}/pulls/7/lineage"),
        None,
        Some(bob_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let pr_lin: PullRequestLineageResponse = serde_json::from_str(&pr_body).unwrap();
    assert_eq!(pr_lin.sessions.len(), 1);
    assert_eq!(
        pr_lin.sessions[0].title.as_deref(),
        Some("Web viewer audit test")
    );

    let (st, sess_body) = get_http(
        format!("{base_url}/v1/projects/{project_id}/sessions/sess-web-1"),
        None,
        Some(bob_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let sess: SessionDetailResponse = serde_json::from_str(&sess_body).unwrap();
    assert_eq!(
        sess.messages[0].content,
        "Check JSON auth and CSRF on viewer"
    );
    assert!(!sess.can_retract);

    let (st, audit_body) = get_http(
        format!("{base_url}/v1/admin/audit-logs"),
        Some(owner.admin_token.clone()),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let audits: AuditLogsResponse = serde_json::from_str(&audit_body).unwrap();
    assert!(
        audits
            .entries
            .iter()
            .any(|e| e.viewer_email == "bob@acme.io" && e.surface == "web_viewer")
    );

    let (owner_cookie, owner_sess) = login_with_token(&base_url, &owner.admin_token).await;
    assert!(owner_sess.is_admin);

    let (st, overview_body) = get_http(
        format!("{base_url}/v1/admin/overview"),
        None,
        Some(owner_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let overview: AdminOverviewResponse = serde_json::from_str(&overview_body).unwrap();
    assert_eq!(overview.tenant_id, owner.tenant_id);
    assert_eq!(overview.active_user_count, 3);
    assert_eq!(overview.total_user_count, 3);
    assert_eq!(overview.group_count, 1);
    assert_eq!(overview.project_count, 1);
    assert!(overview.read_audit_count >= 1);
    assert!(!overview.kms_revoked);
    assert!(!overview.webhook_configured);

    let (st, groups_body) = get_http(
        format!("{base_url}/v1/admin/groups"),
        None,
        Some(owner_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let groups: AdminGroupsResponse = serde_json::from_str(&groups_body).unwrap();
    assert_eq!(groups.groups.len(), 1);
    assert_eq!(groups.groups[0].host_prefix, "github.com/acme");
    assert_eq!(groups.groups[0].project_count, 1);
    assert_eq!(groups.groups[0].member_count, 2);

    let (st, users_body) = get_http(
        format!("{base_url}/v1/admin/users"),
        None,
        Some(owner_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let users: AdminUsersResponse = serde_json::from_str(&users_body).unwrap();
    assert_eq!(users.users.len(), 3);
    assert!(
        users
            .users
            .iter()
            .any(|u| u.email == "owner@acme.io" && u.is_admin)
    );

    let (st, invites_body) = get_http(
        format!("{base_url}/v1/admin/invites"),
        None,
        Some(owner_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    for code in &raw_invite_codes {
        assert!(
            !invites_body.contains(code),
            "raw invite code must never be exposed"
        );
    }
    let invites: AdminInvitesResponse = serde_json::from_str(&invites_body).unwrap();
    assert_eq!(invites.invites.len(), 2);

    let (st, _) = post_cookie_json(
        format!("{base_url}/v1/admin/tenant/pii"),
        owner_cookie.clone(),
        Some("bad-csrf".into()),
        SetTenantPiiRequest {
            pii_patterns: vec![PiiPatternRule {
                name: "ssn".into(),
                regex: r"\d{3}-\d{2}-\d{4}".into(),
            }],
        },
    )
    .await;
    assert_eq!(st, 403);

    let (st, _) = post_cookie_json(
        format!("{base_url}/v1/admin/tenant/pii"),
        owner_cookie.clone(),
        Some(owner_sess.csrf_token.clone()),
        SetTenantPiiRequest {
            pii_patterns: vec![PiiPatternRule {
                name: "ssn".into(),
                regex: r"\d{3}-\d{2}-\d{4}".into(),
            }],
        },
    )
    .await;
    assert_eq!(st, 204);

    let (st, pii_body) = get_http(
        format!("{base_url}/v1/admin/tenant/pii"),
        None,
        Some(owner_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let pii: TenantPiiResponse = serde_json::from_str(&pii_body).unwrap();
    assert_eq!(pii.pii_patterns.len(), 1);
    assert_eq!(pii.pii_patterns[0].name, "ssn");

    let (st, f_before) = get_http(
        format!("{base_url}/v1/admin/tenant/forge"),
        None,
        Some(owner_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let forge_before: TenantForgeStatusResponse = serde_json::from_str(&f_before).unwrap();
    assert!(!forge_before.configured);
    assert_eq!(
        forge_before.tenant_webhook_path,
        format!("/v1/webhooks/github/{}", owner.tenant_id)
    );

    let secret = "super-secret-tenant-webhook-value";
    let (st, _) = post_cookie_json(
        format!("{base_url}/v1/admin/tenant/forge"),
        owner_cookie.clone(),
        Some(owner_sess.csrf_token.clone()),
        SetTenantForgeRequest {
            webhook_secret: secret.into(),
        },
    )
    .await;
    assert_eq!(st, 200);
    let (st, f_after) = get_http(
        format!("{base_url}/v1/admin/tenant/forge"),
        None,
        Some(owner_cookie),
    )
    .await;
    assert_eq!(st, 200);
    assert!(!f_after.contains(secret));
    assert!(
        serde_json::from_str::<TenantForgeStatusResponse>(&f_after)
            .unwrap()
            .configured
    );

    let (alice_cookie, alice_sess) = login_with_token(&base_url, alice_token).await;

    let (st, _) = post_cookie_json(
        format!("{base_url}/v1/projects/{project_id}/sessions/sess-web-1/retract"),
        alice_cookie.clone(),
        Some("invalid-csrf".into()),
        json!({}),
    )
    .await;
    assert_eq!(st, 403);

    {
        let db = connect_db(&db_url, Some(&schema)).await.unwrap();
        let old_ts = now_ms() - 10 * 86_400_000;
        db.execute(
            "UPDATE sessions SET ingested_at_ms = $1 WHERE project_id = $2 AND session_id = 'sess-web-1'",
            &[&old_ts, &project_id],
        )
        .await
        .unwrap();
    }

    let (st, retract_body) = post_cookie_json(
        format!("{base_url}/v1/projects/{project_id}/sessions/sess-web-1/retract"),
        alice_cookie,
        Some(alice_sess.csrf_token),
        json!({}),
    )
    .await;
    assert_eq!(st, 200);
    let retract_resp: RetractSessionResponse = serde_json::from_str(&retract_body).unwrap();
    assert_eq!(retract_resp.session_id, "sess-web-1");

    let (st, gone_body) = get_http(
        format!("{base_url}/v1/projects/{project_id}/sessions/sess-web-1"),
        None,
        Some(bob_cookie.clone()),
    )
    .await;
    assert_eq!(st, 410);
    let gone_err: ApiErrorBody = serde_json::from_str(&gone_body).unwrap();
    assert_eq!(gone_err.code, "session_retracted");

    let (st, pr_after_body) = get_http(
        format!("{base_url}/v1/projects/{project_id}/pulls/7/lineage"),
        None,
        Some(bob_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let pr_after: PullRequestLineageResponse = serde_json::from_str(&pr_after_body).unwrap();
    assert_eq!(pr_after.retracted_count, 1);
    assert!(pr_after.sessions[0].retracted);
    assert_eq!(pr_after.sessions[0].title, None);

    let (st, _) = post_json(
        format!("{base_url}/v1/admin/users/revoke"),
        Some(owner.admin_token.clone()),
        RevokeUserRequest {
            email: "bob@acme.io".into(),
        },
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = get_http(format!("{base_url}/v1/dashboard"), None, Some(bob_cookie)).await;
    assert_eq!(st, 401);
}
