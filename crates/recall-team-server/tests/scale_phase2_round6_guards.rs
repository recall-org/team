#[allow(dead_code)]
mod scale_support;

use std::sync::Arc;
use std::time::Duration;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{
    LocalEnvelopeKms, decrypt_blob, generate_random_32, now_ms, session_aad,
};
use recall_team_server::db::DbPool;
use recall_team_server::ingest::EncryptedHeader;
use recall_team_server::kms::KmsProvider;
use recall_team_server::router::build_router;
use recall_team_server::session_chunks::{decrypt_verified_messages, load_chunks_for_single};
use recall_team_server::state::AppState;
use scale_support::{create_group, enable_repo, ingest, make_sess, post_json, test_db_url};
use team_proto::api::{
    IngestDeltaBase, IngestReplaceBase, IngestV2BatchRequest, IngestV2BatchResponse,
    IngestV2SessionEntry, advance_message_chain, chain_to_hex,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;

async fn setup_r6(prefix: &str) -> Option<(String, DbPool, Arc<LocalEnvelopeKms>, String, String)> {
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
    let state = AppState::with_options(
        pool.clone(),
        Arc::clone(&kms),
        Duration::from_secs(300),
        None,
        Some(url.clone()),
    )
    .unwrap();
    let app = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    create_group(&url, &owner.admin_token, "github.com/acme").await;
    Some((url, pool, kms, owner.admin_token, owner.tenant_id))
}

fn mk_msg(seq: u32, ts: i64, text: &str) -> TeamMessage {
    TeamMessage {
        seq,
        role: if seq % 2 == 1 { "user" } else { "assistant" }.into(),
        content: text.into(),
        timestamp: Some(ts),
    }
}

async fn send_v2(
    url: &str,
    token: &str,
    repo: &str,
    entries: Vec<IngestV2SessionEntry>,
) -> IngestV2BatchResponse {
    let (st, txt) = post_json(
        format!("{url}/v1/sessions/ingest-v2"),
        Some(token.into()),
        IngestV2BatchRequest {
            repo_remote: repo.into(),
            entries,
        },
    )
    .await;
    assert_eq!(st, 200, "ingest-v2 failed: {txt}");
    serde_json::from_str(&txt).unwrap()
}

async fn get_msgs(url: &str, token: &str, sid: &str) -> Vec<TeamMessage> {
    let (st, txt) = post_json(
        format!("{url}/v1/query"),
        Some(token.into()),
        TeamQueryRequest::GetSession {
            session_id: sid.into(),
        },
    )
    .await;
    assert_eq!(st, 200, "get_session failed: {txt}");
    let TeamQueryResponse::Hits { mut hits } = serde_json::from_str(&txt).unwrap() else {
        panic!("expected Hits: {txt}");
    };
    hits.remove(0).messages
}

#[tokio::test]
async fn abandoned_branch_with_new_turns_forks_and_cas_aba_replay_is_blocked() {
    let Some((url, pool, _kms, token, _tid)) = setup_r6("p2r6ab").await else {
        return;
    };
    let repo = "github.com/acme/round6-abandoned";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let e0 = chain_to_hex([0u8; 32]);

    let ma = mk_msg(1, t0, "turn_a");
    let mb = mk_msg(2, t0 + 1_000, "turn_b");
    let mc = mk_msg(3, t0 + 2_000, "turn_c_offline_new");

    let mut s = make_sess(
        "s-ab",
        "codex",
        repo,
        t0 + 1_000,
        "AB",
        None,
        None,
        None,
        vec![],
    );
    s.started_at = t0;
    s.messages = vec![ma.clone(), mb.clone()];
    let c1 = advance_message_chain([0u8; 32], std::slice::from_ref(&ma));
    let c2 = advance_message_chain(c1, std::slice::from_ref(&mb));
    let c3 = advance_message_chain(c2, std::slice::from_ref(&mc));
    let r0 = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(r0.session_revisions.get("s-ab"), Some(&0));

    let mut rw_a = s.clone();
    rw_a.updated_at = Some(t0 + 2_000);
    rw_a.messages = vec![ma.clone()];
    let r_rw = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: rw_a.clone(),
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 2,
                prev_event_count: 0,
                prev_msg_chain: chain_to_hex(c2),
                prev_ev_chain: e0.clone(),
                prev_revision: Some(0),
            }),
        }],
    )
    .await;
    assert_eq!(r_rw.accepted_ids, vec!["s-ab".to_string()]);
    assert_eq!(r_rw.session_revisions.get("s-ab"), Some(&1));

    let stale_ab = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(stale_ab.skipped_stale_ids, vec!["s-ab".to_string()]);
    assert!(stale_ab.conflict_forks.is_empty());

    let mut delta_bc = s.clone();
    delta_bc.updated_at = Some(t0 + 3_000);
    delta_bc.messages = vec![mb.clone(), mc.clone()];
    let d_res = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: delta_bc,
            delta: Some(IngestDeltaBase {
                base_message_count: 1,
                base_event_count: 0,
                base_msg_chain: chain_to_hex(c1),
                base_ev_chain: e0.clone(),
                expected_msg_chain: chain_to_hex(c3),
                expected_ev_chain: e0.clone(),
            }),
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(d_res.needs_full_resync, vec!["s-ab".to_string()]);
    assert!(d_res.skipped_stale_ids.is_empty());

    let mut full_abc = s.clone();
    full_abc.updated_at = Some(t0 + 3_000);
    full_abc.messages = vec![ma.clone(), mb.clone(), mc];
    let f_res = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: full_abc,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let fork_sid = f_res.conflict_forks.get("s-ab").cloned().unwrap();
    assert_eq!(get_msgs(&url, &token, "s-ab").await.len(), 1);
    let fork_msgs = get_msgs(&url, &token, &fork_sid).await;
    assert_eq!(fork_msgs.len(), 3);
    assert_eq!(fork_msgs[2].content, "turn_c_offline_new");

    let mut aba = make_sess("s-aba", "codex", repo, t0, "ABA", None, None, None, vec![]);
    aba.started_at = t0;
    let state_a = vec![ma.clone(), mb.clone()];
    let state_b = vec![ma, mk_msg(2, t0 + 5_000, "state_b")];
    let ca = chain_to_hex(advance_message_chain([0u8; 32], &state_a));
    let cb = chain_to_hex(advance_message_chain([0u8; 32], &state_b));
    aba.messages = state_a.clone();
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: aba.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;

    let mut to_b = aba.clone();
    to_b.updated_at = Some(t0 + 5_000);
    to_b.messages = state_b;
    let rb1 = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: to_b.clone(),
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 2,
                prev_event_count: 0,
                prev_msg_chain: ca.clone(),
                prev_ev_chain: e0.clone(),
                prev_revision: Some(0),
            }),
        }],
    )
    .await;
    assert_eq!(rb1.session_revisions.get("s-aba"), Some(&1));

    let mut back_to_a = aba;
    back_to_a.updated_at = Some(t0 + 6_000);
    back_to_a.messages = state_a;
    let ra2 = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: back_to_a,
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 2,
                prev_event_count: 0,
                prev_msg_chain: cb,
                prev_ev_chain: e0.clone(),
                prev_revision: Some(1),
            }),
        }],
    )
    .await;
    assert_eq!(ra2.session_revisions.get("s-aba"), Some(&2));

    let delayed_aba = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: to_b.clone(),
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 2,
                prev_event_count: 0,
                prev_msg_chain: ca.clone(),
                prev_ev_chain: e0.clone(),
                prev_revision: Some(0),
            }),
        }],
    )
    .await;
    assert_eq!(delayed_aba.skipped_stale_ids, vec!["s-aba".to_string()]);
    assert_eq!(get_msgs(&url, &token, "s-aba").await[1].content, "turn_b");

    {
        let mut db = pool.get().await.unwrap();
        let tx = db.transaction().await.unwrap();
        let pid: String = tx
            .query_one(
                "SELECT id FROM projects WHERE canonical_remote = $1",
                &[&repo],
            )
            .await
            .unwrap()
            .get(0);
        let saved_hdr: Vec<u8> = tx
            .query_one(
                "SELECT encrypted_header FROM sessions WHERE project_id = $1 AND session_id = 's-aba'",
                &[&pid],
            )
            .await
            .unwrap()
            .get(0);
        tx.execute(
            "UPDATE sessions SET encrypted_header = $2 WHERE project_id = $1 AND session_id = 's-aba'",
            &[&pid, &vec![0xbau8, 0xad, 0xf0, 0x0d]],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let corrupt_cas = send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: to_b.clone(),
                delta: None,
                replace_base: Some(IngestReplaceBase {
                    prev_message_count: 2,
                    prev_event_count: 0,
                    prev_msg_chain: ca.clone(),
                    prev_ev_chain: e0.clone(),
                    prev_revision: Some(0),
                }),
            }],
        )
        .await;
        let corrupt_fork = corrupt_cas.conflict_forks.get("s-aba").cloned().unwrap();
        db.execute(
            "DELETE FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid, &corrupt_fork],
        )
        .await
        .unwrap();
        db.execute(
            "UPDATE sessions SET encrypted_header = $2 WHERE project_id = $1 AND session_id = 's-aba'",
            &[&pid, &saved_hdr],
        )
        .await
        .unwrap();
        assert_eq!(get_msgs(&url, &token, "s-aba").await[1].content, "turn_b");
    }

    let fresh_cas = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: to_b,
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 2,
                prev_event_count: 0,
                prev_msg_chain: ca,
                prev_ev_chain: e0,
                prev_revision: Some(2),
            }),
        }],
    )
    .await;
    assert_eq!(fresh_cas.accepted_ids, vec!["s-aba".to_string()]);
    assert_eq!(fresh_cas.session_revisions.get("s-aba"), Some(&3));
    assert_eq!(get_msgs(&url, &token, "s-aba").await[1].content, "state_b");
}

#[tokio::test]
async fn chunk_continuity_exact_bytes_v1_fork_protection_and_same_batch_duplicates() {
    let Some((url, pool, kms, token, tid)) = setup_r6("p2r6misc").await else {
        return;
    };
    let repo = "github.com/acme/round6-misc";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let e0 = chain_to_hex([0u8; 32]);

    let m1 = mk_msg(1, t0, "m1");
    let m2 = mk_msg(2, t0 + 1_000, "m2");
    let m3 = mk_msg(3, t0 + 2_000, "m3");
    let mut base = make_sess("s-chk", "codex", repo, t0, "Chk", None, None, None, vec![]);
    base.started_at = t0;
    base.messages = vec![m1.clone()];
    let c1 = advance_message_chain([0u8; 32], std::slice::from_ref(&m1));
    let c2 = advance_message_chain(c1, std::slice::from_ref(&m2));
    let c3 = advance_message_chain(c2, std::slice::from_ref(&m3));
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: base.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;

    let mut d2 = base.clone();
    d2.updated_at = Some(t0 + 1_000);
    d2.messages = vec![m2.clone()];
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: d2,
                delta: Some(IngestDeltaBase {
                    base_message_count: 1,
                    base_event_count: 0,
                    base_msg_chain: chain_to_hex(c1),
                    base_ev_chain: e0.clone(),
                    expected_msg_chain: chain_to_hex(c2),
                    expected_ev_chain: e0.clone(),
                }),
                replace_base: None,
            }],
        )
        .await
        .accepted_ids,
        vec!["s-chk".to_string()]
    );

    let pid: String = {
        let db = pool.get().await.unwrap();
        let row = db
            .query_one(
                "SELECT id, wrapped_dek FROM projects WHERE canonical_remote = $1",
                &[&repo],
            )
            .await
            .unwrap();
        let (pid, wdek): (String, Vec<u8>) = (row.get(0), row.get(1));
        let dek = kms.unwrap_dek(&wdek).unwrap();
        let enc_hdr: Vec<u8> = db
            .query_one(
                "SELECT encrypted_header FROM sessions WHERE project_id = $1 AND session_id = 's-chk'",
                &[&pid],
            )
            .await
            .unwrap()
            .get(0);
        let hdr: EncryptedHeader = serde_json::from_slice(
            &decrypt_blob(&dek, &session_aad(&tid, &pid, "s-chk", "header"), &enc_hdr).unwrap(),
        )
        .unwrap();
        let expected_bytes = serde_json::to_vec(&vec![m1.clone(), m2.clone()])
            .unwrap()
            .len()
            + 2;
        assert_eq!(hdr.uncompressed_bytes, Some(expected_bytes));
        let mut db_mut = pool.get().await.unwrap();
        let tx = db_mut.transaction().await.unwrap();
        let enc_msgs: Vec<u8> = tx
            .query_one(
                "SELECT encrypted_messages FROM sessions WHERE project_id = $1 AND session_id = 's-chk'",
                &[&pid],
            )
            .await
            .unwrap()
            .get(0);
        let msg_chunks = load_chunks_for_single(&tx, &pid, "s-chk", "messages")
            .await
            .unwrap();
        let (dec_m, read_msg_bytes) =
            decrypt_verified_messages(&dek, &tid, &pid, "s-chk", &hdr, &enc_msgs, &msg_chunks)
                .unwrap();
        assert_eq!(dec_m.len(), 2);
        assert_eq!(read_msg_bytes + 2, expected_bytes);
        tx.commit().await.unwrap();
        pid
    };

    let mut v1_div = base.clone();
    v1_div.updated_at = Some(t0 + 9_000);
    v1_div.messages = vec![m1.clone(), mk_msg(2, t0 + 9_000, "v1_divergent_m2")];
    ingest(&url, &token, repo, vec![v1_div]).await;
    assert_eq!(get_msgs(&url, &token, "s-chk").await[1].content, "m2");
    {
        let db = pool.get().await.unwrap();
        let chunk_cnt: i64 = db
            .query_one(
                "SELECT COUNT(*) FROM session_blob_chunks WHERE project_id = $1 AND session_id = 's-chk'",
                &[&pid],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            chunk_cnt, 1,
            "divergent V1 ingest must not delete V2 chunks"
        );
        let fork_cnt: i64 = db
            .query_one(
                "SELECT COUNT(*) FROM sessions WHERE project_id = $1 AND session_id LIKE 's-chk~fork-%'",
                &[&pid],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(fork_cnt, 1, "divergent V1 ingest must preserve fork row");
        db.execute(
            "DELETE FROM session_blob_chunks WHERE project_id = $1 AND session_id = 's-chk'",
            &[&pid],
        )
        .await
        .unwrap();
    }

    let mut d2_retry = base.clone();
    d2_retry.updated_at = Some(t0 + 1_000);
    d2_retry.messages = vec![m2.clone()];
    let retry_missing = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: d2_retry,
            delta: Some(IngestDeltaBase {
                base_message_count: 1,
                base_event_count: 0,
                base_msg_chain: chain_to_hex(c1),
                base_ev_chain: e0.clone(),
                expected_msg_chain: chain_to_hex(c2),
                expected_ev_chain: e0.clone(),
            }),
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(retry_missing.needs_full_resync, vec!["s-chk".to_string()]);
    assert!(retry_missing.accepted_ids.is_empty());

    let mut d3 = base;
    d3.updated_at = Some(t0 + 2_000);
    d3.messages = vec![m3];
    let d3_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: d3,
            delta: Some(IngestDeltaBase {
                base_message_count: 2,
                base_event_count: 0,
                base_msg_chain: chain_to_hex(c2),
                base_ev_chain: e0.clone(),
                expected_msg_chain: chain_to_hex(c3),
                expected_ev_chain: e0,
            }),
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(d3_resp.needs_full_resync, vec!["s-chk".to_string()]);
    assert!(d3_resp.accepted_ids.is_empty());

    let mut dup_a = make_sess(
        "s-same",
        "codex",
        repo,
        t0 + 1_000,
        "Dup",
        None,
        None,
        None,
        vec![],
    );
    dup_a.started_at = t0;
    dup_a.messages = vec![m1.clone(), mk_msg(2, t0 + 1_000, "same_batch_alpha")];
    let mut dup_b = dup_a.clone();
    dup_b.updated_at = Some(t0 + 2_000);
    dup_b.messages = vec![m1, mk_msg(2, t0 + 2_000, "same_batch_bravo")];
    let dup_resp = send_v2(
        &url,
        &token,
        repo,
        vec![
            IngestV2SessionEntry {
                session: dup_a,
                delta: None,
                replace_base: None,
            },
            IngestV2SessionEntry {
                session: dup_b,
                delta: None,
                replace_base: None,
            },
        ],
    )
    .await;
    assert_eq!(dup_resp.accepted, 2);
    let dup_fork = dup_resp.conflict_forks.get("s-same").cloned().unwrap();
    assert_eq!(
        get_msgs(&url, &token, "s-same").await[1].content,
        "same_batch_alpha"
    );
    assert_eq!(
        get_msgs(&url, &token, &dup_fork).await[1].content,
        "same_batch_bravo"
    );
}
