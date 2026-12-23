mod scale_support;

use std::sync::Arc;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{
    LocalEnvelopeKms, MAX_DECOMPRESSED_BLOB_BYTES, encrypt_blob, generate_random_32, now_ms,
    session_aad,
};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db_pool};
use recall_team_server::ingest::EncryptedHeader;
use recall_team_server::kms::KmsProvider;
use scale_support::{
    create_group, enable_repo, file_ev, get_text, ingest, make_sess, post_json, query_ids,
    spawn_replica, test_db_url,
};
use team_proto::api::{
    IngestDeltaBase, IngestV2BatchRequest, IngestV2BatchResponse, IngestV2SessionEntry,
    advance_event_chain, advance_message_chain, chain_to_hex,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};
use uuid::Uuid;

async fn setup_phase2(
    prefix: &str,
) -> Option<(
    String,
    recall_team_server::db::DbPool,
    Arc<LocalEnvelopeKms>,
    String,
    String,
)> {
    let db_url = test_db_url()?;
    let schema = format!("{prefix}_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let db = pool.get().await.unwrap();
        provision_owner_db(&db, "Acme P2", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let (url, _state) = spawn_replica(pool.clone(), Arc::clone(&kms), false).await;
    create_group(&url, &owner.admin_token, "github.com/acme").await;
    Some((url, pool, kms, owner.admin_token, owner.tenant_id))
}

async fn post_v2(
    url: &str,
    token: &str,
    repo: &str,
    entries: Vec<IngestV2SessionEntry>,
) -> (u16, String) {
    post_json(
        format!("{url}/v1/sessions/ingest-v2"),
        Some(token.into()),
        IngestV2BatchRequest {
            repo_remote: repo.into(),
            entries,
        },
    )
    .await
}

fn turn_msg(seq: u32, ts: i64) -> TeamMessage {
    TeamMessage {
        seq,
        role: if seq % 2 == 1 { "user" } else { "assistant" }.into(),
        content: format!("phase2_delta_token_{seq:03} content body for turn {seq}"),
        timestamp: Some(ts),
    }
}

#[tokio::test]
async fn incremental_append_compacts_at_32_chunks_and_serves_all_read_paths() {
    let Some((url, pool, kms, token, tenant_id)) = setup_phase2("p2sync").await else {
        return;
    };
    let repo = "github.com/acme/delta-repo";
    enable_repo(&url, &token, repo).await;
    let base_ts = now_ms() - 60_000;
    let sid = "sess-delta-35";

    let m1 = turn_msg(1, base_ts);
    let e1 = file_ev(1, "src/turn_01.rs");
    let mut all_msgs = vec![m1.clone()];
    let mut all_evs = vec![e1.clone()];
    let mut msg_chain = advance_message_chain([0u8; 32], &all_msgs);
    let mut ev_chain = advance_event_chain([0u8; 32], &all_evs);

    let mut s1 = make_sess(
        sid,
        "codex",
        repo,
        base_ts,
        "Phase 2 Delta Session",
        None,
        Some("feat/delta-sync"),
        None,
        vec![e1],
    );
    s1.messages = vec![m1];
    let (st, txt) = post_v2(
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
    assert_eq!(st, 200, "initial v2 full failed: {txt}");

    let (pid, wrapped_dek, initial_enc_msgs): (String, Vec<u8>, Vec<u8>) = {
        let db = pool.get().await.unwrap();
        let r = db
            .query_one(
                "SELECT p.id, p.wrapped_dek, s.encrypted_messages
                 FROM projects p
                 JOIN sessions s ON s.project_id = p.id
                 WHERE p.canonical_remote = $1 AND s.session_id = $2",
                &[&repo, &sid],
            )
            .await
            .unwrap();
        (r.get(0), r.get(1), r.get(2))
    };

    for turn in 2..=33u32 {
        let ts = base_ts + i64::from(turn) * 100;
        let next_m = turn_msg(turn, ts);
        let next_e = file_ev(turn, &format!("src/turn_{turn:02}.rs"));
        let next_msg_chain = advance_message_chain(msg_chain, std::slice::from_ref(&next_m));
        let next_ev_chain = advance_event_chain(ev_chain, std::slice::from_ref(&next_e));
        let mut delta_s = make_sess(
            sid,
            "codex",
            repo,
            ts,
            "Phase 2 Delta Session",
            None,
            Some("feat/delta-sync"),
            None,
            vec![next_e.clone()],
        );
        delta_s.started_at = base_ts - 1_000;
        delta_s.messages = vec![next_m.clone()];
        let delta = IngestDeltaBase {
            base_message_count: all_msgs.len(),
            base_event_count: all_evs.len(),
            base_msg_chain: chain_to_hex(msg_chain),
            base_ev_chain: chain_to_hex(ev_chain),
            expected_msg_chain: chain_to_hex(next_msg_chain),
            expected_ev_chain: chain_to_hex(next_ev_chain),
        };
        let (st, txt) = post_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: delta_s,
                delta: Some(delta),
                replace_base: None,
            }],
        )
        .await;
        assert_eq!(st, 200, "delta turn {turn} failed: {txt}");
        let resp: IngestV2BatchResponse = serde_json::from_str(&txt).unwrap();
        assert_eq!(resp.accepted, 1);
        assert!(resp.needs_full_resync.is_empty());
        all_msgs.push(next_m);
        all_evs.push(next_e);
        msg_chain = next_msg_chain;
        ev_chain = next_ev_chain;
    }

    {
        let db = pool.get().await.unwrap();
        let after_32_enc_msgs: Vec<u8> = db
            .query_one(
                "SELECT encrypted_messages FROM sessions WHERE project_id = $1 AND session_id = $2",
                &[&pid, &sid],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            after_32_enc_msgs, initial_enc_msgs,
            "base encrypted_messages must not be rewritten during 32 delta appends"
        );
        let msg_chunks: i64 = db
            .query_one(
                "SELECT COUNT(*) FROM session_blob_chunks WHERE project_id = $1 AND session_id = $2 AND kind = 'messages'",
                &[&pid, &sid],
            )
            .await
            .unwrap()
            .get(0);
        let ev_chunks: i64 = db
            .query_one(
                "SELECT COUNT(*) FROM session_blob_chunks WHERE project_id = $1 AND session_id = $2 AND kind = 'events'",
                &[&pid, &sid],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(msg_chunks, 32);
        assert_eq!(ev_chunks, 32);
    }

    let (st, txt) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::GetSession {
            session_id: sid.into(),
        },
    )
    .await;
    assert_eq!(st, 200);
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&txt).unwrap() else {
        panic!("expected Hits: {txt}");
    };
    assert_eq!(hits[0].messages, all_msgs);

    assert_eq!(
        query_ids(
            &url,
            &token,
            TeamQueryRequest::SearchMessages {
                query: "phase2_delta_token_017".into(),
                session_id: None,
                limit: Some(5),
            }
        )
        .await,
        vec![sid.to_string()]
    );
    assert_eq!(
        query_ids(
            &url,
            &token,
            TeamQueryRequest::SearchSessions {
                query: "phase2_delta_token_029".into(),
                repo_remote: None,
                source: None,
                limit: Some(5),
            }
        )
        .await,
        vec![sid.to_string()]
    );
    assert_eq!(
        query_ids(
            &url,
            &token,
            TeamQueryRequest::FileHistory {
                path: "src/turn_25.rs".into(),
                repo_remote: None,
                limit: Some(5),
            }
        )
        .await,
        vec![sid.to_string()]
    );

    let (t_st, t_txt) = post_json(
        format!("{url}/v1/auth/web-ticket"),
        Some(token.clone()),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(t_st, 200);
    let ticket: team_proto::api::WebTicketResponse = serde_json::from_str(&t_txt).unwrap();
    let raw_ticket = ticket
        .login_url
        .split("?t=")
        .nth(1)
        .expect("ticket query parameter")
        .to_string();
    let url_web = url.clone();
    let pid_web = pid.clone();
    let session_detail: team_proto::api::SessionDetailResponse =
        tokio::task::spawn_blocking(move || {
            let agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .build()
                .new_agent();
            let redeem = agent
                .post(&format!("{url_web}/v1/auth/session/ticket"))
                .send_json(serde_json::json!({ "ticket": raw_ticket }))
                .unwrap();
            assert_eq!(redeem.status().as_u16(), 200);
            let set_cookie = redeem
                .headers()
                .get("set-cookie")
                .and_then(|v| v.to_str().ok())
                .expect("web-ticket login must return set-cookie");
            let cookie_pair = set_cookie.split(';').next().unwrap_or("").trim();
            let mut resp = agent
                .get(&format!("{url_web}/v1/projects/{pid_web}/sessions/{sid}"))
                .header("Cookie", cookie_pair)
                .call()
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            let body = resp.body_mut().read_to_string().unwrap();
            serde_json::from_str(&body).unwrap()
        })
        .await
        .unwrap();
    assert!(
        session_detail
            .messages
            .iter()
            .any(|m| m.content.contains("phase2_delta_token_033"))
    );
    assert!(
        session_detail
            .touched_files
            .iter()
            .any(|f| f == "src/turn_25.rs")
    );

    for turn in 34..=35u32 {
        let ts = base_ts + i64::from(turn) * 100;
        let next_m = turn_msg(turn, ts);
        let next_e = file_ev(turn, &format!("src/turn_{turn:02}.rs"));
        let next_msg_chain = advance_message_chain(msg_chain, std::slice::from_ref(&next_m));
        let next_ev_chain = advance_event_chain(ev_chain, std::slice::from_ref(&next_e));
        let mut delta_s = make_sess(
            sid,
            "codex",
            repo,
            ts,
            "Phase 2 Delta Session",
            None,
            Some("feat/delta-sync"),
            None,
            vec![next_e.clone()],
        );
        delta_s.started_at = base_ts - 1_000;
        delta_s.messages = vec![next_m.clone()];
        let delta = IngestDeltaBase {
            base_message_count: all_msgs.len(),
            base_event_count: all_evs.len(),
            base_msg_chain: chain_to_hex(msg_chain),
            base_ev_chain: chain_to_hex(ev_chain),
            expected_msg_chain: chain_to_hex(next_msg_chain),
            expected_ev_chain: chain_to_hex(next_ev_chain),
        };
        let (st, txt) = post_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: delta_s,
                delta: Some(delta),
                replace_base: None,
            }],
        )
        .await;
        assert_eq!(st, 200, "turn {turn} failed: {txt}");
        all_msgs.push(next_m);
        all_evs.push(next_e);
        msg_chain = next_msg_chain;
        ev_chain = next_ev_chain;

        let db = pool.get().await.unwrap();
        let total_chunks: i64 = db
            .query_one(
                "SELECT COUNT(*) FROM session_blob_chunks WHERE project_id = $1 AND session_id = $2",
                &[&pid, &sid],
            )
            .await
            .unwrap()
            .get(0);
        if turn == 34 {
            assert_eq!(total_chunks, 0, "turn 34 must trigger 32-chunk compaction");
        } else {
            assert_eq!(total_chunks, 2, "turn 35 must resume chunk appending");
        }
    }

    let (st, txt) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::GetSession {
            session_id: sid.into(),
        },
    )
    .await;
    assert_eq!(st, 200);
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&txt).unwrap() else {
        panic!("expected Hits");
    };
    assert_eq!(hits[0].messages, all_msgs);

    let mut wrong_base = make_sess(
        sid,
        "codex",
        repo,
        base_ts + 4_000,
        "Phase 2 Delta Session",
        Some("extra"),
        None,
        None,
        Vec::new(),
    );
    wrong_base.started_at = base_ts - 1_000;
    let missing_s = make_sess(
        "sess-missing-base",
        "codex",
        repo,
        base_ts + 4_000,
        "Missing",
        Some("extra"),
        None,
        None,
        Vec::new(),
    );
    let bogus_delta = IngestDeltaBase {
        base_message_count: 1,
        base_event_count: 0,
        base_msg_chain: "ff".repeat(32),
        base_ev_chain: "00".repeat(32),
        expected_msg_chain: "aa".repeat(32),
        expected_ev_chain: "00".repeat(32),
    };
    let (st, txt) = post_v2(
        &url,
        &token,
        repo,
        vec![
            IngestV2SessionEntry {
                session: wrong_base,
                delta: Some(bogus_delta.clone()),
                replace_base: None,
            },
            IngestV2SessionEntry {
                session: missing_s,
                delta: Some(bogus_delta),
                replace_base: None,
            },
        ],
    )
    .await;
    assert_eq!(st, 200, "resync check failed: {txt}");
    let resync_resp: IngestV2BatchResponse = serde_json::from_str(&txt).unwrap();
    assert_eq!(
        resync_resp.needs_full_resync,
        vec![sid.to_string(), "sess-missing-base".to_string()]
    );

    {
        let db = pool.get().await.unwrap();
        let dek = kms.unwrap_dek(&wrapped_dek).unwrap();
        let near_limit_hdr = serde_json::to_vec(&EncryptedHeader {
            title: "Near Limit".into(),
            excerpt: None,
            summary: None,
            last_reply_excerpt: None,
            message_count: Some(all_msgs.len()),
            event_count: Some(all_evs.len()),
            msg_chain: Some(chain_to_hex(msg_chain)),
            ev_chain: Some(chain_to_hex(ev_chain)),
            msg_chunk_count: 1,
            ev_chunk_count: 1,
            uncompressed_bytes: Some(MAX_DECOMPRESSED_BLOB_BYTES as usize - 10),
            ..EncryptedHeader::default()
        })
        .unwrap();
        let enc_hdr = encrypt_blob(
            &dek,
            &session_aad(&tenant_id, &pid, sid, "header"),
            &near_limit_hdr,
        )
        .unwrap();
        db.execute(
            "UPDATE sessions SET encrypted_header = $3 WHERE project_id = $1 AND session_id = $2",
            &[&pid, &sid, &enc_hdr],
        )
        .await
        .unwrap();
    }
    let overflow_m = turn_msg(36, base_ts + 5_000);
    let next_m_chain = advance_message_chain(msg_chain, std::slice::from_ref(&overflow_m));
    let mut overflow_s = make_sess(
        sid,
        "codex",
        repo,
        base_ts + 5_000,
        "Near Limit",
        None,
        None,
        None,
        Vec::new(),
    );
    overflow_s.messages = vec![overflow_m.clone()];
    let sibling_ok = make_sess(
        "sibling-ok",
        "codex",
        repo,
        base_ts + 5_000,
        "Sibling Healthy",
        Some("sibling session must still sync"),
        None,
        None,
        Vec::new(),
    );
    let (st, txt) = post_v2(
        &url,
        &token,
        repo,
        vec![
            IngestV2SessionEntry {
                session: overflow_s,
                delta: Some(IngestDeltaBase {
                    base_message_count: all_msgs.len(),
                    base_event_count: all_evs.len(),
                    base_msg_chain: chain_to_hex(msg_chain),
                    base_ev_chain: chain_to_hex(ev_chain),
                    expected_msg_chain: chain_to_hex(next_m_chain),
                    expected_ev_chain: chain_to_hex(ev_chain),
                }),
                replace_base: None,
            },
            IngestV2SessionEntry {
                session: sibling_ok,
                delta: None,
                replace_base: None,
            },
        ],
    )
    .await;
    assert_eq!(st, 200, "per-session oversize must not abort batch: {txt}");
    let over_resp: IngestV2BatchResponse = serde_json::from_str(&txt).unwrap();
    assert_eq!(over_resp.rejected_oversize_ids, vec![sid.to_string()]);
    assert_eq!(over_resp.accepted_ids, vec!["sibling-ok".to_string()]);

    let mut shrink_overwrite = make_sess(
        sid,
        "codex",
        repo,
        base_ts + 6_000,
        "Shrunk V1 Overwrite",
        Some("shrunk v1 overwrite must be rejected"),
        None,
        None,
        Vec::new(),
    );
    shrink_overwrite.started_at = base_ts - 1_000;
    ingest(&url, &token, repo, vec![shrink_overwrite]).await;
    {
        let db = pool.get().await.unwrap();
        let left: i64 = db
            .query_one(
                "SELECT COUNT(*) FROM session_blob_chunks WHERE project_id = $1 AND session_id = $2",
                &[&pid, &sid],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(left, 2, "shrinking V1 snapshot must leave chunks intact");
    }

    let mut full_ext_msgs = all_msgs.clone();
    full_ext_msgs.push(overflow_m);
    let mut full_ext_evs = all_evs.clone();
    full_ext_evs.push(file_ev(36, "src/turn_36.rs"));
    let mut full_overwrite = make_sess(
        sid,
        "codex",
        repo,
        base_ts + 7_000,
        "Full V1 Extension",
        Some("v1 full extension clears chunks losslessly"),
        None,
        None,
        full_ext_evs,
    );
    full_overwrite.started_at = base_ts - 1_000;
    full_overwrite.messages = full_ext_msgs;
    ingest(&url, &token, repo, vec![full_overwrite]).await;
    {
        let db = pool.get().await.unwrap();
        let left: i64 = db
            .query_one(
                "SELECT COUNT(*) FROM session_blob_chunks WHERE project_id = $1 AND session_id = $2",
                &[&pid, &sid],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(left, 0, "full snapshot extension must clear chunks");
    }
    let (gst36, gtxt36) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::GetSession {
            session_id: sid.into(),
        },
    )
    .await;
    assert_eq!(gst36, 200, "get_session after V1 ext failed: {gtxt36}");
    let TeamQueryResponse::Hits { hits: h36 } = serde_json::from_str(&gtxt36).unwrap() else {
        panic!("expected hits: {gtxt36}");
    };
    assert_eq!(h36[0].messages.len(), 36);
    assert_eq!(
        query_ids(
            &url,
            &token,
            TeamQueryRequest::FileHistory {
                path: "src/turn_36.rs".into(),
                repo_remote: None,
                limit: Some(5),
            }
        )
        .await,
        vec![sid.to_string()]
    );

    let _ = get_text(format!("{url}/healthz"), None).await;
}
