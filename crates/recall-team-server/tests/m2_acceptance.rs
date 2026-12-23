use std::sync::Arc;
use std::time::Duration;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db, connect_db_pool};
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use team_proto::api::{
    ActivateInviteRequest, ActivateInviteResponse, AuditLogsResponse, CreateGroupRequest,
    EnableProjectRequest, EnableProjectResponse, FlushKeysRequest, IngestBatchRequest,
    IngestBatchResponse, IngestEventPayload, IngestSessionPayload, InviteUserRequest,
    InviteUserResponse, RevokeUserRequest, Role, Visibility,
};
use team_proto::federation::{TeamErrorCode, TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;
use uuid::Uuid;

fn test_db_url() -> Option<String> {
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ if std::env::var("CI").is_ok() => {
            panic!("TEST_DATABASE_URL must be set in CI")
        }
        _ => None,
    }
}

struct TestServer {
    base_url: String,
    admin_token: String,
    schema: String,
    db_url: String,
}

async fn start_test_server() -> Option<TestServer> {
    let db_url = test_db_url()?;
    let schema = format!("t_{}", Uuid::new_v4().simple());
    let db = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = db.get().await.unwrap();
        provision_owner_db(&client, "Acme Corp", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let state = AppState::new(db, kms, Duration::from_secs(300)).unwrap();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Some(TestServer {
        base_url: format!("http://{addr}"),
        admin_token: owner.admin_token,
        schema,
        db_url,
    })
}

async fn post_raw<Req: serde::Serialize + Send + 'static>(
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

async fn get_raw(url: String, token: String) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut resp = agent
            .get(&url)
            .header("Authorization", &format!("Bearer {token}"))
            .call()
            .unwrap();
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap();
        (status, text)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn m2_full_control_plane_encryption_rbac_audit_retract_and_kms_revoke() {
    let Some(srv) = start_test_server().await else {
        return;
    };

    let (st, _) = post_raw(
        format!("{}/v1/auth/activate", srv.base_url),
        None,
        ActivateInviteRequest {
            invite_code: "inv_bogus".into(),
        },
    )
    .await;
    assert_eq!(st, 401);

    let (st, _) = post_raw(
        format!("{}/v1/admin/groups", srv.base_url),
        Some(srv.admin_token.clone()),
        CreateGroupRequest {
            host_prefix: "https://GitHub.com/acme/".into(),
            visibility: Visibility::Private,
            maintainer_only_create: false,
        },
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = post_raw(
        format!("{}/v1/admin/groups", srv.base_url),
        Some(srv.admin_token.clone()),
        CreateGroupRequest {
            host_prefix: "github.com/acme-locked".into(),
            visibility: Visibility::Private,
            maintainer_only_create: true,
        },
    )
    .await;
    assert_eq!(st, 200);

    let invite = |email: &str, group: &str, role: Role| {
        let url = format!("{}/v1/admin/invites", srv.base_url);
        let tok = srv.admin_token.clone();
        let req = InviteUserRequest {
            email: email.into(),
            tenant_role: None,
            group_prefix: Some(group.into()),
            group_role: Some(role),
            ttl_hours: Some(24),
        };
        async move {
            let (s, body) = post_raw(url, Some(tok), req).await;
            assert_eq!(s, 200, "{body}");
            serde_json::from_str::<InviteUserResponse>(&body).unwrap()
        }
    };

    let inv_alice = invite("alice@acme.io", "github.com/acme", Role::Developer).await;
    let inv_bob = invite("bob@acme.io", "github.com/acme", Role::Developer).await;
    let inv_carol = invite("carol@acme.io", "github.com/acme", Role::Guest).await;

    let (st, body) = post_raw(
        format!("{}/v1/auth/activate", srv.base_url),
        None,
        ActivateInviteRequest {
            invite_code: inv_alice.invite_code.clone(),
        },
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let alice: ActivateInviteResponse = serde_json::from_str(&body).unwrap();
    assert!(
        alice
            .excluded_remotes
            .contains(&"github.com/acme".to_string())
    );

    let (st, _) = post_raw(
        format!("{}/v1/auth/activate", srv.base_url),
        None,
        ActivateInviteRequest {
            invite_code: inv_alice.invite_code,
        },
    )
    .await;
    assert_eq!(st, 401);

    let (_, bob_body) = post_raw(
        format!("{}/v1/auth/activate", srv.base_url),
        None,
        ActivateInviteRequest {
            invite_code: inv_bob.invite_code,
        },
    )
    .await;
    let bob: ActivateInviteResponse = serde_json::from_str(&bob_body).unwrap();

    let (_, carol_body) = post_raw(
        format!("{}/v1/auth/activate", srv.base_url),
        None,
        ActivateInviteRequest {
            invite_code: inv_carol.invite_code,
        },
    )
    .await;
    let carol: ActivateInviteResponse = serde_json::from_str(&carol_body).unwrap();

    let (st, _) = post_raw(
        format!("{}/v1/projects/enable", srv.base_url),
        Some(alice.token.clone()),
        EnableProjectRequest {
            repo_remote: "git@github.com:alice-personal/blog.git".into(),
            aliases: vec![],
            visibility: None,
        },
    )
    .await;
    assert_eq!(st, 403);

    let (st, _) = post_raw(
        format!("{}/v1/projects/enable", srv.base_url),
        Some(alice.token.clone()),
        EnableProjectRequest {
            repo_remote: "git@github.com:acme-locked/vault.git".into(),
            aliases: vec![],
            visibility: None,
        },
    )
    .await;
    assert_eq!(st, 403);

    let (st, _) = post_raw(
        format!("{}/v1/projects/enable", srv.base_url),
        Some(alice.token.clone()),
        EnableProjectRequest {
            repo_remote: "git@github.com:acme/payments.git".into(),
            aliases: vec!["git@github.com:acme-locked/hijack.git".into()],
            visibility: None,
        },
    )
    .await;
    assert_eq!(st, 403);

    let (st, en_body) = post_raw(
        format!("{}/v1/projects/enable", srv.base_url),
        Some(alice.token.clone()),
        EnableProjectRequest {
            repo_remote: "git@github.com:acme/payments.git".into(),
            aliases: vec!["https://github.com/acme/payments.git".into()],
            visibility: None,
        },
    )
    .await;
    assert_eq!(st, 200, "{en_body}");
    let enabled: EnableProjectResponse = serde_json::from_str(&en_body).unwrap();
    assert_eq!(enabled.project.canonical_remote, "github.com/acme/payments");

    let marker = "zephyr_idempotency_token_987";
    let (st, ing_body) = post_raw(
        format!("{}/v1/sessions/ingest", srv.base_url),
        Some(alice.token.clone()),
        IngestBatchRequest {
            repo_remote: "https://github.com/acme/payments".into(),
            sessions: vec![IngestSessionPayload {
                session_id: "sess-1".into(),
                source: "codex".into(),
                source_id: "src-1".into(),
                title: format!("Fix {marker} retry"),
                summary: Some(format!("Added {marker} guard")),
                repo_remote: Some("github.com/acme/payments".into()),
                started_at: now_ms(),
                updated_at: Some(now_ms()),
                git_branch: Some("fix/idempotency".into()),
                head_commit: Some("abc1234".into()),
                local_only: false,
                is_merged_pr: false,
                outcome_badge: None,
                web_url: None,
                messages: vec![TeamMessage {
                    seq: 1,
                    role: "assistant".into(),
                    timestamp: Some(now_ms()),
                    content: format!("Implemented {marker} in checkout.rs"),
                }],
                events: vec![IngestEventPayload {
                    seq: 1,
                    kind: "file_edit".into(),
                    target: Some("src/checkout.rs".into()),
                    files: vec!["src/checkout.rs".into()],
                }],
            }],
        },
    )
    .await;
    assert_eq!(st, 200, "{ing_body}");
    let ing: IngestBatchResponse = serde_json::from_str(&ing_body).unwrap();
    assert_eq!(ing.accepted, 1);

    let inspect_db = connect_db(&srv.db_url, Some(&srv.schema)).await.unwrap();
    let raw_row = inspect_db
        .query_one(
            "SELECT encrypted_header, encrypted_messages, encrypted_events FROM sessions WHERE session_id = 'sess-1'",
            &[],
        )
        .await
        .unwrap();
    for idx in 0..3 {
        let blob: Vec<u8> = raw_row.get(idx);
        let text = String::from_utf8_lossy(&blob);
        assert!(!text.contains(marker), "plaintext leaked into column {idx}");
        assert!(
            !text.contains("checkout.rs"),
            "path leaked into column {idx}"
        );
    }

    let (st, _) = post_raw(
        format!("{}/v1/sessions/ingest", srv.base_url),
        Some(bob.token.clone()),
        IngestBatchRequest {
            repo_remote: "https://github.com/acme/payments".into(),
            sessions: vec![IngestSessionPayload {
                session_id: "sess-1".into(),
                source: "codex".into(),
                source_id: "src-1".into(),
                title: "Forged overwrite".into(),
                summary: None,
                repo_remote: Some("github.com/acme/payments".into()),
                started_at: now_ms(),
                updated_at: Some(now_ms()),
                git_branch: None,
                head_commit: None,
                local_only: false,
                is_merged_pr: false,
                outcome_badge: None,
                web_url: None,
                messages: vec![],
                events: vec![],
            }],
        },
    )
    .await;
    assert_eq!(st, 403);

    let (st, q_body) = post_raw(
        format!("{}/v1/query", srv.base_url),
        Some(bob.token.clone()),
        TeamQueryRequest::SearchSessions {
            query: "zephyr token 987".into(),
            source: None,
            repo_remote: Some("git@github.com:acme/payments.git".into()),
            limit: Some(10),
        },
    )
    .await;
    assert_eq!(st, 200, "{q_body}");
    let q_resp: TeamQueryResponse = serde_json::from_str(&q_body).unwrap();
    match q_resp {
        TeamQueryResponse::Hits { hits } => {
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].session_id, "sess-1");
            assert_eq!(hits[0].author.as_deref(), Some("alice@acme.io"));
        }
        other => panic!("expected hits, got {other:?}"),
    }

    let (st, fh_body) = post_raw(
        format!("{}/v1/query", srv.base_url),
        Some(bob.token.clone()),
        TeamQueryRequest::FileHistory {
            path: "src/checkout.rs".into(),
            repo_remote: None,
            limit: Some(10),
        },
    )
    .await;
    assert_eq!(st, 200, "{fh_body}");
    let fh_resp: TeamQueryResponse = serde_json::from_str(&fh_body).unwrap();
    match fh_resp {
        TeamQueryResponse::Hits { hits } => {
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].event_target.as_deref(), Some("src/checkout.rs"));
        }
        other => panic!("expected file history hits, got {other:?}"),
    }

    let (st, gs_body) = post_raw(
        format!("{}/v1/query", srv.base_url),
        Some(carol.token.clone()),
        TeamQueryRequest::GetSession {
            session_id: "sess-1".into(),
        },
    )
    .await;
    assert_eq!(st, 200, "{gs_body}");
    let (st, audit_body) = get_raw(
        format!("{}/v1/admin/audit-logs", srv.base_url),
        srv.admin_token.clone(),
    )
    .await;
    assert_eq!(st, 200, "{audit_body}");
    let audit: AuditLogsResponse = serde_json::from_str(&audit_body).unwrap();
    assert_eq!(audit.entries.len(), 1);
    assert_eq!(audit.entries[0].viewer_email, "carol@acme.io");
    assert_eq!(audit.entries[0].viewer_role, "guest");
    assert_eq!(audit.entries[0].session_id, "sess-1");

    let (st, _) = post_raw(
        format!("{}/v1/admin/users/revoke", srv.base_url),
        Some(srv.admin_token.clone()),
        RevokeUserRequest {
            email: "bob@acme.io".into(),
        },
    )
    .await;
    assert_eq!(st, 200);

    let (st, revoked_body) = post_raw(
        format!("{}/v1/query", srv.base_url),
        Some(bob.token.clone()),
        TeamQueryRequest::SearchSessions {
            query: marker.into(),
            source: None,
            repo_remote: None,
            limit: Some(10),
        },
    )
    .await;
    assert_eq!(st, 200, "{revoked_body}");
    assert!(!revoked_body.contains("sess-1"));
    let rev_resp: TeamQueryResponse = serde_json::from_str(&revoked_body).unwrap();
    match rev_resp {
        TeamQueryResponse::Error { error } => {
            assert_eq!(error.code, TeamErrorCode::AccountRevoked);
        }
        other => panic!("expected account_revoked, got {other:?}"),
    }

    let (st, _) = post_raw(
        format!("{}/v1/admin/flush-keys", srv.base_url),
        Some(srv.admin_token.clone()),
        FlushKeysRequest {
            revoke_kms: true,
            restore_kms: false,
        },
    )
    .await;
    assert_eq!(st, 200);

    let (st, kms_fail) = post_raw(
        format!("{}/v1/query", srv.base_url),
        Some(alice.token.clone()),
        TeamQueryRequest::SearchSessions {
            query: marker.into(),
            source: None,
            repo_remote: None,
            limit: Some(10),
        },
    )
    .await;
    assert_eq!(st, 503, "{kms_fail}");
    assert!(!kms_fail.contains(marker));

    let (st, _) = post_raw(
        format!("{}/v1/admin/flush-keys", srv.base_url),
        Some(srv.admin_token.clone()),
        FlushKeysRequest {
            revoke_kms: false,
            restore_kms: true,
        },
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = post_raw(
        format!("{}/v1/query", srv.base_url),
        Some(alice.token.clone()),
        TeamQueryRequest::RetractSession {
            session_id: "sess-1".into(),
        },
    )
    .await;
    assert_eq!(st, 200);

    let (st, after_retract) = post_raw(
        format!("{}/v1/query", srv.base_url),
        Some(alice.token.clone()),
        TeamQueryRequest::SearchSessions {
            query: marker.into(),
            source: None,
            repo_remote: None,
            limit: Some(10),
        },
    )
    .await;
    assert_eq!(st, 200);
    let after: TeamQueryResponse = serde_json::from_str(&after_retract).unwrap();
    match after {
        TeamQueryResponse::Hits { hits } => assert!(hits.is_empty()),
        other => panic!("expected empty hits after retract, got {other:?}"),
    }
}
