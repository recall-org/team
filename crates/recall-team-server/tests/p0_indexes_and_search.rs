use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db_pool};
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use team_proto::api::{
    ActivateInviteRequest, ActivateInviteResponse, CreateGroupRequest, EnableProjectRequest,
    IngestBatchRequest, IngestSessionPayload, InviteUserRequest, InviteUserResponse, Role,
    Visibility,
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

#[tokio::test]
async fn schema_creates_gin_search_indexes_and_uses_gin_plan_for_search() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("idx_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    {
        let db = pool.get().await.unwrap();
        db.batch_execute(
            "CREATE INDEX IF NOT EXISTS idx_session_commit_lookup ON session_commit_links (project_id, commit_sha);
             DELETE FROM schema_migrations;",
        )
        .await
        .unwrap();
    }

    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let index_names: BTreeSet<String> = {
        let db = pool.get().await.unwrap();
        db.query(
            "SELECT indexname FROM pg_indexes WHERE schemaname = $1",
            &[&schema],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get(0))
        .collect()
    };
    let table_names: BTreeSet<String> = {
        let db = pool.get().await.unwrap();
        db.query(
            "SELECT tablename FROM pg_tables WHERE schemaname = $1",
            &[&schema],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get(0))
        .collect()
    };
    assert!(!table_names.contains("session_blind_tokens"));
    assert!(!table_names.contains("session_file_tokens"));
    assert!(table_names.contains("session_search_index"));
    assert!(table_names.contains("session_search_meta"));
    assert!(table_names.contains("project_session_stats_shards"));
    assert!(
        !index_names.contains("idx_session_commit_lookup"),
        "expected idx_session_commit_lookup to be dropped"
    );
    assert!(
        !index_names.contains("idx_session_search_project_ts"),
        "expected idx_session_search_project_ts to be dropped"
    );
    for required in [
        "idx_session_search_blind_gin",
        "idx_session_search_file_gin",
        "idx_session_search_meta_project_ts",
        "idx_session_commit_session",
        "idx_sessions_project_active_recent",
        "idx_sessions_project_branch",
        "idx_sessions_project_head_commit7",
        "idx_sessions_project_updated_ms",
        "idx_sessions_project_stale_unbadged",
        "idx_ppr_project_window",
        "idx_ppr_project_head_branch",
        "idx_ppr_project_head_sha7",
        "idx_pcommits_project_pr",
        "idx_pcommits_project_sha7",
        "idx_read_audit_logs_tenant_id",
        "idx_web_sessions_expires",
        "idx_webhook_deliveries_received",
    ] {
        assert!(index_names.contains(required), "missing index {required}");
    }

    let mut db = pool.get().await.unwrap();
    let tx = db.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL enable_seqscan = off;")
        .await
        .unwrap();
    let blind_plan: String = tx
        .query(
            "EXPLAIN SELECT project_id, session_id FROM session_search_index WHERE blind_hashes @> ARRAY[12345::BIGINT]",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        blind_plan.contains("idx_session_search_blind_gin"),
        "expected idx_session_search_blind_gin in plan:\n{blind_plan}"
    );
    let file_plan: String = tx
        .query(
            "EXPLAIN SELECT project_id, session_id FROM session_search_index WHERE file_hashes @> ARRAY[12345::BIGINT]",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        file_plan.contains("idx_session_search_file_gin"),
        "expected idx_session_search_file_gin in plan:\n{file_plan}"
    );
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn search_messages_early_stop_preserves_exact_order_and_bounds_guest_audit_logs() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("sme_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = pool.get().await.unwrap();
        provision_owner_db(&client, "Acme SearchMsg", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let state = AppState::with_options(
        pool.clone(),
        kms,
        Duration::from_secs(300),
        None,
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

    let (st, _) = post_json(
        format!("{base_url}/v1/projects/enable"),
        Some(owner.admin_token.clone()),
        EnableProjectRequest {
            repo_remote: "github.com/acme/msg-repo".into(),
            aliases: Vec::new(),
            visibility: Some(Visibility::Private),
        },
    )
    .await;
    assert_eq!(st, 200);

    let (st, inv_txt) = post_json(
        format!("{base_url}/v1/admin/invites"),
        Some(owner.admin_token.clone()),
        InviteUserRequest {
            email: "guest@acme.io".into(),
            tenant_role: None,
            group_prefix: Some("github.com/acme".into()),
            group_role: Some(Role::Guest),
            ttl_hours: Some(24),
        },
    )
    .await;
    assert_eq!(st, 200);
    let inv: InviteUserResponse = serde_json::from_str(&inv_txt).unwrap();
    let (st, act_txt) = post_json(
        format!("{base_url}/v1/auth/activate"),
        None,
        ActivateInviteRequest {
            invite_code: inv.invite_code,
        },
    )
    .await;
    assert_eq!(st, 200);
    let guest_token = serde_json::from_str::<ActivateInviteResponse>(&act_txt)
        .unwrap()
        .token;

    let mut batch = Vec::new();
    let top_ts = 1_797_000_999_000i64;
    for (sid, ts) in [("tie-b", top_ts), ("tie-a", top_ts), ("tie-c", top_ts)] {
        batch.push(IngestSessionPayload {
            session_id: sid.into(),
            source: "codex".into(),
            source_id: sid.into(),
            title: format!("Tie {sid}"),
            summary: None,
            repo_remote: Some("github.com/acme/msg-repo".into()),
            started_at: ts - 1000,
            updated_at: Some(ts),
            git_branch: None,
            head_commit: None,
            local_only: false,
            is_merged_pr: false,
            outcome_badge: None,
            web_url: None,
            messages: vec![
                TeamMessage {
                    seq: 1,
                    role: "user".into(),
                    content: format!("earlystop_needle message one in {sid}"),
                    timestamp: None,
                },
                TeamMessage {
                    seq: 2,
                    role: "assistant".into(),
                    content: format!("earlystop_needle message two in {sid}"),
                    timestamp: None,
                },
            ],
            events: vec![],
        });
    }
    for i in 0..57i64 {
        let ts = top_ts - (i + 1) * 10_000;
        let sid = format!("older-{i:03}");
        batch.push(IngestSessionPayload {
            session_id: sid.clone(),
            source: "codex".into(),
            source_id: sid.clone(),
            title: format!("Older {i}"),
            summary: None,
            repo_remote: Some("github.com/acme/msg-repo".into()),
            started_at: ts - 1000,
            updated_at: Some(ts),
            git_branch: None,
            head_commit: None,
            local_only: false,
            is_merged_pr: false,
            outcome_badge: None,
            web_url: None,
            messages: vec![TeamMessage {
                seq: 1,
                role: "user".into(),
                content: format!("earlystop_needle older session {i}"),
                timestamp: None,
            }],
            events: vec![],
        });
    }
    for chunk in batch.chunks(30) {
        let (st, _) = post_json(
            format!("{base_url}/v1/sessions/ingest"),
            Some(owner.admin_token.clone()),
            IngestBatchRequest {
                repo_remote: "github.com/acme/msg-repo".into(),
                sessions: chunk.to_vec(),
            },
        )
        .await;
        assert_eq!(st, 200);
    }

    let (st, q_txt) = post_json(
        format!("{base_url}/v1/query"),
        Some(guest_token),
        TeamQueryRequest::SearchMessages {
            query: "earlystop_needle".into(),
            session_id: None,
            limit: Some(5),
        },
    )
    .await;
    assert_eq!(st, 200);
    let resp: TeamQueryResponse = serde_json::from_str(&q_txt).unwrap();
    let TeamQueryResponse::Hits { hits } = resp else {
        panic!("expected Hits");
    };
    let ordered: Vec<(String, Option<u32>)> = hits
        .into_iter()
        .map(|h| (h.session_id, h.message_seq))
        .collect();
    assert_eq!(
        ordered,
        vec![
            ("tie-a".into(), Some(1)),
            ("tie-a".into(), Some(2)),
            ("tie-b".into(), Some(1)),
            ("tie-b".into(), Some(2)),
            ("tie-c".into(), Some(1)),
        ]
    );

    let audit_count: i64 = {
        let db = pool.get().await.unwrap();
        db.query_one(
            "SELECT count(*) FROM read_audit_logs WHERE tenant_id = $1",
            &[&owner.tenant_id],
        )
        .await
        .unwrap()
        .get(0)
    };
    assert!(
        audit_count <= 10,
        "expected early stop to bound audited sessions, got {audit_count}"
    );
}
