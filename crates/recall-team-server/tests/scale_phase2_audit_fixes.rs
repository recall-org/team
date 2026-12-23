#[allow(dead_code)]
mod scale_support;

use std::sync::Arc;
use std::time::Duration;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{
    LocalEnvelopeKms, encrypt_blob, generate_random_32, now_ms, session_aad,
};
use recall_team_server::db::DbPool;
use recall_team_server::forge::GitHubApp;
use recall_team_server::ingest::EncryptedHeader;
use recall_team_server::kms::KmsProvider;
use recall_team_server::router::build_router;
use recall_team_server::session_chunks::session_chunk_aad;
use recall_team_server::state::AppState;
use scale_support::{
    create_group, enable_repo, file_ev, ingest, make_sess, post_json, query_ids, test_db_url,
};
use team_proto::api::{
    IngestDeltaBase, IngestEventPayload, IngestSessionPayload, IngestV2BatchRequest,
    IngestV2BatchResponse, IngestV2SessionEntry, advance_event_chain, advance_message_chain,
    chain_to_hex,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;

async fn setup_audit_server(
    prefix: &str,
) -> Option<(
    String,
    DbPool,
    Arc<LocalEnvelopeKms>,
    String,
    String,
    String,
    String,
)> {
    let db_url = test_db_url()?;
    let schema = format!(
        "t_{prefix}_{}",
        uuid::Uuid::new_v4().simple().to_string().get(..10).unwrap()
    );
    let pool = DbPool::connect(&db_url, Some(&schema), 16).await.unwrap();
    let owner = provision_owner_db(
        &pool.get().await.unwrap(),
        &format!("Org {prefix}"),
        &format!("owner@{prefix}.test"),
    )
    .await
    .unwrap();
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let gh = Arc::new(GitHubApp::new(b"whsec_audit_dedup".to_vec()).unwrap());
    let state = AppState::with_options(
        pool.clone(),
        Arc::clone(&kms),
        Duration::from_secs(300),
        Some(gh),
        Some(url.clone()),
    )
    .unwrap();
    let app = build_router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    create_group(&url, &owner.admin_token, "github.com/acme").await;
    Some((
        url,
        pool,
        kms,
        owner.admin_token,
        owner.tenant_id,
        db_url,
        schema,
    ))
}

async fn post_v2(
    url: &str,
    token: &str,
    repo: &str,
    entries: Vec<IngestV2SessionEntry>,
) -> (u16, String) {
    post_json(
        format!("{url}/v1/sessions/ingest-v2"),
        Some(token.to_string()),
        IngestV2BatchRequest {
            repo_remote: repo.to_string(),
            entries,
        },
    )
    .await
}

fn turn_msg(seq: u32, ts: i64, text: &str) -> TeamMessage {
    TeamMessage {
        seq,
        role: if seq % 2 == 1 { "user" } else { "assistant" }.into(),
        content: text.into(),
        timestamp: Some(ts),
    }
}

#[tokio::test]
async fn ntp_clock_step_back_and_preupgrade_future_rows_never_lose_turns() {
    let Some((url, pool, _kms, token, _tid, db_url, schema)) = setup_audit_server("p2ntp").await
    else {
        return;
    };
    let repo = "github.com/acme/ntp-stepback";
    enable_repo(&url, &token, repo).await;
    let now = now_ms();
    let fast_ts = now + 240_000;

    let m1 = turn_msg(1, fast_ts, "turn_1_fast_clock");
    let e1 = file_ev(1, "src/step1.rs");
    let c_m1 = advance_message_chain([0u8; 32], std::slice::from_ref(&m1));
    let c_e1 = advance_event_chain([0u8; 32], std::slice::from_ref(&e1));

    let mut s1 = make_sess(
        "s-ntp",
        "codex",
        repo,
        fast_ts,
        "NTP Stepback",
        None,
        None,
        None,
        vec![e1.clone()],
    );
    s1.started_at = fast_ts - 1_000;
    s1.messages = vec![m1.clone()];
    let (st1, txt1) = post_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s1,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(st1, 200, "seed failed: {txt1}");
    let r1: IngestV2BatchResponse = serde_json::from_str(&txt1).unwrap();
    assert_eq!(r1.accepted_ids, vec!["s-ntp".to_string()]);

    let stepped_back_ts = now + 5_000;
    let m2 = turn_msg(2, stepped_back_ts, "turn_2_after_ntp_stepback");
    let e2 = file_ev(2, "src/step2.rs");
    let c_m2 = advance_message_chain(c_m1, std::slice::from_ref(&m2));
    let c_e2 = advance_event_chain(c_e1, std::slice::from_ref(&e2));
    let mut s2 = make_sess(
        "s-ntp",
        "codex",
        repo,
        stepped_back_ts,
        "NTP Stepback",
        None,
        None,
        None,
        vec![e2.clone()],
    );
    s2.started_at = fast_ts - 1_000;
    s2.messages = vec![m2.clone()];
    let (st2, txt2) = post_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s2,
            delta: Some(IngestDeltaBase {
                base_message_count: 1,
                base_event_count: 1,
                base_msg_chain: chain_to_hex(c_m1),
                base_ev_chain: chain_to_hex(c_e1),
                expected_msg_chain: chain_to_hex(c_m2),
                expected_ev_chain: chain_to_hex(c_e2),
            }),
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(st2, 200, "stepback delta failed: {txt2}");
    let r2: IngestV2BatchResponse = serde_json::from_str(&txt2).unwrap();
    assert_eq!(r2.accepted_ids, vec!["s-ntp".to_string()]);
    assert!(r2.skipped_stale_ids.is_empty());

    let m3 = turn_msg(
        3,
        stepped_back_ts + 1_000,
        "turn_3_full_prefix_ext_stepback",
    );
    let e3 = file_ev(3, "src/step3.rs");
    let mut s3 = make_sess(
        "s-ntp",
        "codex",
        repo,
        stepped_back_ts + 1_000,
        "NTP Stepback",
        None,
        None,
        None,
        vec![e1.clone(), e2.clone(), e3],
    );
    s3.started_at = fast_ts - 1_000;
    s3.messages = vec![m1.clone(), m2.clone(), m3];
    let (st3, txt3) = post_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s3,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(st3, 200, "full prefix ext failed: {txt3}");
    let r3: IngestV2BatchResponse = serde_json::from_str(&txt3).unwrap();
    assert_eq!(r3.accepted_ids, vec!["s-ntp".to_string()]);

    let mut shrunk = make_sess(
        "s-ntp",
        "codex",
        repo,
        fast_ts + 10_000,
        "Shrunk",
        None,
        None,
        None,
        vec![],
    );
    shrunk.messages = vec![m1];
    let (st_s, txt_s) = post_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: shrunk,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(st_s, 200);
    let r_s: IngestV2BatchResponse = serde_json::from_str(&txt_s).unwrap();
    assert_eq!(r_s.skipped_stale_ids, vec!["s-ntp".to_string()]);
    assert!(r_s.accepted_ids.is_empty());

    let (gst, gtxt) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::GetSession {
            session_id: "s-ntp".into(),
        },
    )
    .await;
    assert_eq!(gst, 200, "get_session failed: {gtxt}");
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&gtxt).unwrap() else {
        panic!("expected hits: {gtxt}");
    };
    assert_eq!(hits[0].messages.len(), 3);
    assert_eq!(hits[0].messages[1].content, "turn_2_after_ntp_stepback");
    assert_eq!(
        hits[0].messages[2].content,
        "turn_3_full_prefix_ext_stepback"
    );

    {
        let db = pool.get().await.unwrap();
        let pid: String = db
            .query_one(
                "SELECT id FROM projects WHERE canonical_remote = $1",
                &[&repo],
            )
            .await
            .unwrap()
            .get(0);
        let two_years_future = now + 2 * 365 * 86_400_000i64;
        let past_micros = (now - 60_000) * 1_000i64;
        db.execute(
            "UPDATE sessions SET updated_at = $2 WHERE project_id = $1 AND session_id = 's-ntp'",
            &[&pid, &two_years_future],
        )
        .await
        .unwrap();
        db.execute(
            "UPDATE session_search_meta SET sort_ts_ms = $2 WHERE project_id = $1 AND session_id = 's-ntp'",
            &[&pid, &two_years_future],
        )
        .await
        .unwrap();
        db.execute(
            "UPDATE sessions SET started_at = $2 WHERE project_id = $1 AND session_id = 's-ntp'",
            &[&pid, &past_micros],
        )
        .await
        .unwrap();
        db.execute("DELETE FROM schema_migrations WHERE version = 1", &[])
            .await
            .unwrap();
        let _reboot = DbPool::connect(&db_url, Some(&schema), 4).await.unwrap();
        let cur_ver: i64 = db
            .query_one("SELECT MAX(version) FROM schema_migrations", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            cur_ver,
            recall_team_server::schema_migrations::LATEST_MIGRATION_VERSION
        );
        let row = db
            .query_one(
                "SELECT started_at, updated_at FROM sessions WHERE project_id = $1 AND session_id = 's-ntp'",
                &[&pid],
            )
            .await
            .unwrap();
        let fixed_start: i64 = row.get(0);
        let fixed_upd: i64 = row.get(1);
        assert_eq!(fixed_start, now - 60_000, "microseconds must convert to ms");
        assert!(
            fixed_upd <= now_ms() + 10_000,
            "future updated_at must clamp: {fixed_upd}"
        );
        db.execute(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at_ms) VALUES (99, '9999_future', 'abc', 1)",
            &[],
        )
        .await
        .unwrap();
        assert!(DbPool::connect(&db_url, Some(&schema), 4).await.is_err());
        db.execute("DELETE FROM schema_migrations WHERE version = 99", &[])
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn tampered_chunk_chain_is_rejected_by_read_paths() {
    let Some((url, pool, kms, token, tid, _db_url, _schema)) = setup_audit_server("p2chain").await
    else {
        return;
    };
    let repo = "github.com/acme/chain-verify";
    enable_repo(&url, &token, repo).await;
    let now = now_ms();
    let m1 = turn_msg(1, now - 2_000, "valid_base_turn");
    let m2 = turn_msg(2, now - 1_000, "valid_chunk_turn_needle");
    let c1 = advance_message_chain([0u8; 32], std::slice::from_ref(&m1));
    let c2 = advance_message_chain(c1, std::slice::from_ref(&m2));
    let e0 = chain_to_hex([0u8; 32]);

    let mut s1 = make_sess(
        "s-tamper",
        "codex",
        repo,
        now - 2_000,
        "Chain",
        None,
        None,
        None,
        vec![],
    );
    s1.messages = vec![m1];
    assert_eq!(
        post_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: s1,
                delta: None,
                replace_base: None,
            }]
        )
        .await
        .0,
        200
    );
    let mut s2 = make_sess(
        "s-tamper",
        "codex",
        repo,
        now - 1_000,
        "Chain",
        None,
        None,
        None,
        vec![],
    );
    s2.messages = vec![m2];
    assert_eq!(
        post_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: s2,
                delta: Some(IngestDeltaBase {
                    base_message_count: 1,
                    base_event_count: 0,
                    base_msg_chain: chain_to_hex(c1),
                    base_ev_chain: e0.clone(),
                    expected_msg_chain: chain_to_hex(c2),
                    expected_ev_chain: e0,
                }),
                replace_base: None,
            }],
        )
        .await
        .0,
        200
    );

    {
        let db = pool.get().await.unwrap();
        let prow = db
            .query_one(
                "SELECT id, wrapped_dek FROM projects WHERE canonical_remote = $1",
                &[&repo],
            )
            .await
            .unwrap();
        let pid: String = prow.get(0);
        let wdek: Vec<u8> = prow.get(1);
        let dek = kms.unwrap_dek(&wdek).unwrap();
        let forged = vec![turn_msg(2, now - 1_000, "forged_chunk_replacement")];
        let enc_forged = encrypt_blob(
            &dek,
            &session_chunk_aad(&tid, &pid, "s-tamper", "messages", 1),
            &serde_json::to_vec(&forged).unwrap(),
        )
        .unwrap();
        db.execute(
            "UPDATE session_blob_chunks SET encrypted_payload = $3
             WHERE project_id = $1 AND session_id = $2 AND kind = 'messages' AND chunk_seq = 1",
            &[&pid, &"s-tamper", &enc_forged],
        )
        .await
        .unwrap();
        let _ = EncryptedHeader::default();
        let _ = session_aad(&tid, &pid, "s-tamper", "header");
    }

    let (gst, _) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::GetSession {
            session_id: "s-tamper".into(),
        },
    )
    .await;
    assert_eq!(gst, 500, "get_session must reject tampered chunk chain");

    let hits = query_ids(
        &url,
        &token,
        TeamQueryRequest::SearchMessages {
            query: "forged_chunk_replacement".into(),
            session_id: None,
            limit: Some(5),
        },
    )
    .await;
    assert!(hits.is_empty(), "search must skip tampered chunk chain");
}

#[tokio::test]
async fn future_clock_skew_timestamps_clamp_and_never_freeze_session() {
    let Some((url, pool, _kms, token, _tid, _db_url, _schema)) = setup_audit_server("p2skew").await
    else {
        return;
    };
    let repo = "github.com/acme/clock-skew";
    enable_repo(&url, &token, repo).await;
    let now = now_ms();
    let far_future = now + 365 * 86_400_000;

    let mut s_future = IngestSessionPayload {
        session_id: "sess-skew".into(),
        source: "codex".into(),
        source_id: "sess-skew".into(),
        title: "Broken Laptop Clock".into(),
        summary: None,
        repo_remote: Some(repo.into()),
        started_at: far_future,
        updated_at: Some(far_future + 10_000),
        git_branch: None,
        head_commit: None,
        local_only: false,
        is_merged_pr: false,
        outcome_badge: None,
        web_url: None,
        messages: vec![turn_msg(1, far_future, "future_turn_1")],
        events: Vec::<IngestEventPayload>::new(),
    };
    ingest(&url, &token, repo, vec![s_future.clone()]).await;

    let (persisted_updated, meta_sort_ts): (i64, i64) = {
        let db = pool.get().await.unwrap();
        let row = db
            .query_one(
                "SELECT COALESCE(s.updated_at, s.started_at), m.sort_ts_ms
                 FROM sessions s
                 JOIN session_search_meta m
                   ON m.project_id = s.project_id AND m.session_id = s.session_id
                 WHERE s.session_id = 'sess-skew'",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    let after_first = now_ms();
    assert!(persisted_updated <= after_first + 1_000);
    assert!(persisted_updated >= now - 5_000);
    assert_eq!(meta_sort_ts, persisted_updated);

    tokio::time::sleep(Duration::from_millis(25)).await;
    let fixed_now = now_ms();
    s_future.started_at = now - 10_000;
    s_future.updated_at = Some(fixed_now);
    s_future
        .messages
        .push(turn_msg(2, fixed_now, "normal_turn_2"));
    ingest(&url, &token, repo, vec![s_future]).await;

    let (st, txt) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::GetSession {
            session_id: "sess-skew".into(),
        },
    )
    .await;
    assert_eq!(st, 200);
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&txt).unwrap() else {
        panic!("expected Hits");
    };
    assert_eq!(hits[0].messages.len(), 2);
}

#[test]
fn pg_tls_dsn_mode_precedence_and_at_in_query_param() {
    use recall_team_server::db_tls::{PgTlsConfig, PgTlsMode};
    assert_eq!(
        PgTlsConfig::from_parts("postgres://postgres@127.0.0.1:5432/db", None, None)
            .unwrap()
            .mode(),
        PgTlsMode::Disable
    );
    assert_eq!(
        PgTlsConfig::from_parts(
            "postgres://postgres@db.internal:5432/db?application_name=recall&sslmode=verify-full",
            None,
            None,
        )
        .unwrap()
        .mode(),
        PgTlsMode::VerifyFull
    );
    assert_eq!(
        PgTlsConfig::from_parts(
            "postgres://postgres@127.0.0.1:5432/db?sslmode=disable",
            Some("verify-ca"),
            None,
        )
        .unwrap()
        .mode(),
        PgTlsMode::VerifyCa
    );
    assert_eq!(
        PgTlsConfig::from_parts(
            "postgres://u:pw@db.internal:5432/recall?options=x@y&sslmode=verify-ca",
            None,
            None,
        )
        .unwrap()
        .mode(),
        PgTlsMode::VerifyCa
    );
    assert!(
        PgTlsConfig::from_parts(
            "postgres://postgres@127.0.0.1:5432/db",
            Some("verfiy-full"),
            None,
        )
        .is_err()
    );
    assert!(
        PgTlsConfig::from_parts(
            "postgres://postgres@127.0.0.1:5432/db?sslmode=bogus",
            None,
            None,
        )
        .is_err()
    );
}
