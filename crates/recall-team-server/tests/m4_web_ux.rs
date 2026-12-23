use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderValue;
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
    ActivateInviteRequest, ActivateInviteResponse, BrowserSessionResponse, CreateGroupRequest,
    CurrentSessionResponse, DashboardResponse, EnableProjectRequest, EnableProjectResponse,
    IngestBatchRequest, IngestEventPayload, IngestSessionPayload, InviteUserRequest,
    InviteUserResponse, ProjectDetailResponse, PullRequestLineageResponse, Role,
    SessionDetailResponse, Visibility, WebTicketResponse,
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

async fn get_http(
    url: String,
    token: Option<String>,
    cookie: Option<String>,
) -> (u16, String, Option<String>) {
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
        let req_id = r
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        (
            r.status().as_u16(),
            r.body_mut().read_to_string().unwrap(),
            req_id,
        )
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn web_ticket_json_api_middleware_cors_and_legacy_404() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("m4ux_{}", Uuid::new_v4().simple());
    let db = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = db.get().await.unwrap();
        provision_owner_db(&client, "Acme UX", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let github_app = Arc::new(GitHubApp::new(b"ux-hook-secret".to_vec()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let inspect_pool = db.clone();
    let state = AppState::with_full_options(
        db,
        kms,
        Duration::from_secs(300),
        Some(github_app),
        Some(base_url.clone()),
        Some("https://ui.acme.example".to_string()),
        vec![HeaderValue::from_static("https://ui.acme.example")],
        Duration::from_secs(30),
        Duration::from_secs(300),
    )
    .unwrap();
    let app = build_router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    for legacy_path in ["/", "/web", "/web/login", "/admin"] {
        let (status, _, req_id) = get_http(format!("{base_url}{legacy_path}"), None, None).await;
        assert_eq!(
            status, 404,
            "legacy HTML route {legacy_path} must return 404"
        );
        assert!(req_id.is_some(), "x-request-id header must be present");
    }

    let (cors_status, acao, acac, echoed_req_id) = tokio::task::spawn_blocking({
        let url = format!("{base_url}/healthz");
        move || {
            let r = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .new_agent()
                .get(&url)
                .header("Origin", "https://ui.acme.example")
                .header("X-Request-Id", "req-custom-123")
                .call()
                .unwrap();
            (
                r.status().as_u16(),
                r.headers()
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string),
                r.headers()
                    .get("access-control-allow-credentials")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string),
                r.headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string),
            )
        }
    })
    .await
    .unwrap();
    assert_eq!(cors_status, 200);
    assert_eq!(acao.as_deref(), Some("https://ui.acme.example"));
    assert_eq!(acac.as_deref(), Some("true"));
    assert_eq!(echoed_req_id.as_deref(), Some("req-custom-123"));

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

    let (st, inv_body) = post_json(
        format!("{base_url}/v1/admin/invites"),
        Some(owner.admin_token.clone()),
        InviteUserRequest {
            email: "alice@acme.io".into(),
            tenant_role: None,
            group_prefix: Some("github.com/acme".into()),
            group_role: Some(Role::Developer),
            ttl_hours: Some(24),
        },
    )
    .await;
    assert_eq!(st, 200);
    let inv: InviteUserResponse = serde_json::from_str(&inv_body).unwrap();
    let (st, act_body) = post_json(
        format!("{base_url}/v1/auth/activate"),
        None,
        ActivateInviteRequest {
            invite_code: inv.invite_code,
        },
    )
    .await;
    assert_eq!(st, 200);
    let alice_token = serde_json::from_str::<ActivateInviteResponse>(&act_body)
        .unwrap()
        .token;

    let (st, ticket_body) = post_json(
        format!("{base_url}/v1/auth/web-ticket"),
        Some(alice_token.clone()),
        json!({}),
    )
    .await;
    assert_eq!(st, 200);
    let ticket: WebTicketResponse = serde_json::from_str(&ticket_body).unwrap();
    assert!(
        ticket
            .login_url
            .starts_with("https://ui.acme.example/login/ticket?t=wtk_")
    );
    assert!(ticket.expires_at_ms > now_ms());
    let raw_ticket = ticket.login_url.split("?t=").nth(1).unwrap().to_string();

    let (redeem_status, redeem_body, redeem_cookie, redeem_ref, redeem_cc) =
        tokio::task::spawn_blocking({
            let url = format!("{base_url}/v1/auth/session/ticket");
            let t = raw_ticket.clone();
            move || {
                let mut r = ureq::Agent::config_builder()
                    .http_status_as_error(false)
                    .build()
                    .new_agent()
                    .post(&url)
                    .send_json(json!({ "ticket": t }))
                    .unwrap();
                let sc = r
                    .headers()
                    .get("set-cookie")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let rp = r
                    .headers()
                    .get("referrer-policy")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let cc = r
                    .headers()
                    .get("cache-control")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let st = r.status().as_u16();
                let body = r.body_mut().read_to_string().unwrap();
                (st, body, sc, rp, cc)
            }
        })
        .await
        .unwrap();
    assert_eq!(redeem_status, 200);
    assert_eq!(redeem_ref.as_deref(), Some("no-referrer"));
    assert_eq!(redeem_cc.as_deref(), Some("no-store"));
    let set_cookie = redeem_cookie.expect("session cookie");
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Path=/;"));
    assert!(set_cookie.contains("Secure"));
    let alice_cookie = set_cookie
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let session_resp: BrowserSessionResponse = serde_json::from_str(&redeem_body).unwrap();
    assert_eq!(session_resp.user.email, "alice@acme.io");
    assert!(!session_resp.is_admin);
    assert!(session_resp.csrf_token.starts_with("csrf_"));

    let (second_use_status, _) = post_json(
        format!("{base_url}/v1/auth/session/ticket"),
        None,
        json!({ "ticket": raw_ticket }),
    )
    .await;
    assert_eq!(second_use_status, 401);

    let (st, exp_ticket_body) = post_json(
        format!("{base_url}/v1/auth/web-ticket"),
        Some(alice_token.clone()),
        json!({}),
    )
    .await;
    assert_eq!(st, 200);
    let exp_ticket: WebTicketResponse = serde_json::from_str(&exp_ticket_body).unwrap();
    let exp_raw = exp_ticket
        .login_url
        .split("?t=")
        .nth(1)
        .unwrap()
        .to_string();
    {
        let db = connect_db(&db_url, Some(&schema)).await.unwrap();
        let past = now_ms() - 1_000;
        db.execute("UPDATE web_login_tickets SET expires_at_ms = $1", &[&past])
            .await
            .unwrap();
    }
    let (expired_status, _) = post_json(
        format!("{base_url}/v1/auth/session/ticket"),
        None,
        json!({ "ticket": exp_raw }),
    )
    .await;
    assert_eq!(expired_status, 401);

    let (st, cur_body, _) = get_http(
        format!("{base_url}/v1/auth/session"),
        None,
        Some(alice_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let cur: CurrentSessionResponse = serde_json::from_str(&cur_body).unwrap();
    assert_eq!(cur.user.email, "alice@acme.io");
    assert_eq!(
        cur.csrf_token.as_deref(),
        Some(session_resp.csrf_token.as_str())
    );

    let (st, en_body) = post_json(
        format!("{base_url}/v1/projects/enable"),
        Some(alice_token.clone()),
        EnableProjectRequest {
            repo_remote: "git@github.com:acme/uxdemo.git".into(),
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
            repo_remote: "github.com/acme/uxdemo".into(),
            sessions: vec![IngestSessionPayload {
                session_id: "sess-ux-1".into(),
                source: "claude-code".into(),
                source_id: "ux-1".into(),
                title: "Fix payment retry backoff".into(),
                summary: None,
                repo_remote: Some("github.com/acme/uxdemo".into()),
                started_at: started,
                updated_at: Some(started + 60),
                git_branch: Some("feat/retry-backoff".into()),
                head_commit: Some("abcdef1234567890abcdef1234567890abcdef12".into()),
                local_only: false,
                is_merged_pr: false,
                outcome_badge: None,
                web_url: None,
                messages: vec![
                    TeamMessage {
                        seq: 1,
                        role: "user".into(),
                        content: "<ADDITIONAL_METADATA>env=dev</ADDITIONAL_METADATA><USER_REQUEST>Add jittered backoff to payment retries</USER_REQUEST>".into(),
                        timestamp: None,
                    },
                    TeamMessage {
                        seq: 2,
                        role: "assistant".into(),
                        content: "Added exponential backoff with jitter in src/payment_retry.rs.".into(),
                        timestamp: None,
                    },
                ],
                events: vec![IngestEventPayload {
                    seq: 1,
                    kind: "file_write".into(),
                    target: Some("src/payment_retry.rs".into()),
                    files: vec!["src/payment_retry.rs".into()],
                }],
            }],
        },
    )
    .await;
    assert_eq!(st, 200);

    let pr_payload = json!({
        "action": "closed",
        "pull_request": {
            "number": 12,
            "title": "feat: payment retry backoff",
            "state": "closed",
            "merged": true,
            "html_url": "javascript:alert(1)",
            "head": {"ref": "feat/retry-backoff", "sha": "abcdef1234567890abcdef1234567890abcdef12"},
            "base": {"ref": "main", "sha": "0000000000000000000000000000000000000001"},
            "merge_commit_sha": "fedcba0987654321fedcba0987654321fedcba09",
            "changed_files_paths": ["src/payment_retry.rs"]
        },
        "repository": {"full_name": "acme/uxdemo", "html_url": "https://github.com/acme/uxdemo", "default_branch": "main"}
    });
    let raw = serde_json::to_vec(&pr_payload).unwrap();
    let sig = sign_webhook("ux-hook-secret", &raw);
    let hook_url = format!("{base_url}/v1/webhooks/github");
    let st = tokio::task::spawn_blocking(move || {
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent()
            .post(&hook_url)
            .header("Content-Type", "application/json")
            .header("X-GitHub-Event", "pull_request")
            .header("X-GitHub-Delivery", "ux-pr-12")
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
            "ux-pr-12 webhook lineage job did not drain in time"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let (st, dash_body, _) = get_http(
        format!("{base_url}/v1/dashboard"),
        None,
        Some(alice_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let dash: DashboardResponse = serde_json::from_str(&dash_body).unwrap();
    assert_eq!(dash.projects.len(), 1);
    assert_eq!(dash.projects[0].session_count, 1);
    assert_eq!(dash.projects[0].pr_count, 1);
    assert_eq!(dash.recent_pull_requests.len(), 1);
    assert_eq!(dash.recent_pull_requests[0].html_url, None);
    assert_eq!(dash.recent_sessions.len(), 1);
    assert_eq!(dash.recent_sessions[0].title, "Fix payment retry backoff");
    assert!(
        dash.recent_sessions[0]
            .excerpt
            .as_deref()
            .unwrap_or("")
            .contains("Add jittered backoff")
    );
    assert!(
        !dash.recent_sessions[0]
            .excerpt
            .as_deref()
            .unwrap_or("")
            .contains("ADDITIONAL_METADATA")
    );

    let (st, proj_body, _) = get_http(
        format!("{base_url}/v1/projects/{project_id}"),
        None,
        Some(alice_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let proj_detail: ProjectDetailResponse = serde_json::from_str(&proj_body).unwrap();
    assert_eq!(proj_detail.project.project_id, project_id);
    assert_eq!(proj_detail.pull_requests.len(), 1);
    assert_eq!(proj_detail.sessions.len(), 1);

    let (st, pr_body, _) = get_http(
        format!("{base_url}/v1/projects/{project_id}/pulls/12/lineage"),
        None,
        Some(alice_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let pr_lin: PullRequestLineageResponse = serde_json::from_str(&pr_body).unwrap();
    assert_eq!(pr_lin.pull_request.html_url, None);
    assert_eq!(pr_lin.sessions.len(), 1);
    assert_eq!(
        pr_lin.sessions[0].web_url.as_deref(),
        Some(format!("https://ui.acme.example/sessions/{project_id}/sess-ux-1").as_str())
    );

    let (st, sess_body, _) = get_http(
        format!("{base_url}/v1/projects/{project_id}/sessions/sess-ux-1"),
        None,
        Some(alice_cookie.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let sess: SessionDetailResponse = serde_json::from_str(&sess_body).unwrap();
    assert_eq!(sess.title, "Fix payment retry backoff");
    assert_eq!(sess.prompt_count, 1);
    assert_eq!(sess.reply_count, 1);
    assert_eq!(sess.messages.len(), 2);
    assert_eq!(sess.touched_files, vec!["src/payment_retry.rs"]);
    assert_eq!(sess.linked_pull_requests.len(), 1);
    assert_eq!(sess.linked_pull_requests[0].pr_number, 12);
    assert!(sess.can_retract);
    assert!(!sess.retracted);

    let (del_no_csrf, del_ok, del_cookie) = tokio::task::spawn_blocking({
        let url = format!("{base_url}/v1/auth/session");
        let cookie = alice_cookie.clone();
        let csrf = session_resp.csrf_token.clone();
        move || {
            let agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .new_agent();
            let no_csrf = agent
                .delete(&url)
                .header("Cookie", &cookie)
                .call()
                .unwrap()
                .status()
                .as_u16();
            let r = agent
                .delete(&url)
                .header("Cookie", &cookie)
                .header("X-CSRF-Token", &csrf)
                .call()
                .unwrap();
            let sc = r
                .headers()
                .get("set-cookie")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            (no_csrf, r.status().as_u16(), sc)
        }
    })
    .await
    .unwrap();
    assert_eq!(del_no_csrf, 403);
    assert_eq!(del_ok, 204);
    assert!(del_cookie.unwrap_or_default().contains("Max-Age=0"));

    let (st_after, _, _) = get_http(
        format!("{base_url}/v1/auth/session"),
        None,
        Some(alice_cookie),
    )
    .await;
    assert_eq!(st_after, 401);
}
