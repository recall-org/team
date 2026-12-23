#[allow(dead_code)]
mod scale_support;

use std::sync::Arc;
use std::time::Duration;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, decrypt_blob, generate_random_32, now_ms};
use recall_team_server::db::DbPool;
use recall_team_server::kms::KmsProvider;
use recall_team_server::router::build_router;
use recall_team_server::session_chunks::session_chunk_aad;
use recall_team_server::state::AppState;
use scale_support::{create_group, enable_repo, make_sess, post_json, test_db_url};
use team_proto::api::{
    IngestDeltaBase, IngestReplaceBase, IngestV2BatchRequest, IngestV2BatchResponse,
    IngestV2SessionEntry, advance_message_chain, chain_to_hex,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;

async fn setup_r9(prefix: &str) -> Option<(String, DbPool, Arc<LocalEnvelopeKms>, String, String)> {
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

async fn get_hit(url: &str, token: &str, sid: &str) -> team_proto::federation::TeamHit {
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
    hits.remove(0)
}

#[tokio::test]
async fn round9_cross_target_cas_corrupt_delta_partial_chunks_and_meta_preservation() {
    let Some((url, pool, kms, token, tid)) = setup_r9("p2r9a").await else {
        return;
    };
    let repo = "github.com/acme/round9-guards";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let e0 = chain_to_hex([0u8; 32]);

    let mx = mk_msg(1, t0, "turn_x");
    let my = mk_msg(2, t0 + 1_000, "turn_y_unique");
    let mc = mk_msg(2, t0 + 2_000, "turn_c_other");
    let mz = mk_msg(1, t0, "turn_z");

    let mut base_f8 = make_sess("s-r9-f8", "codex", repo, t0, "F8", None, None, None, vec![]);
    base_f8.started_at = t0;
    base_f8.messages = vec![mz.clone()];
    let cz = chain_to_hex(advance_message_chain([0u8; 32], std::slice::from_ref(&mz)));
    let cx = chain_to_hex(advance_message_chain([0u8; 32], std::slice::from_ref(&mx)));
    let cxy = chain_to_hex(advance_message_chain([0u8; 32], &[mx.clone(), my.clone()]));
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: base_f8.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut only_x = base_f8.clone();
    only_x.updated_at = Some(t0 + 1_000);
    only_x.messages = vec![mx.clone()];
    let fx_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: only_x,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let fork_x = fx_resp.conflict_forks.get("s-r9-f8").cloned().unwrap();
    let mut fork_append_y = base_f8.clone();
    fork_append_y.session_id = fork_x.clone();
    fork_append_y.updated_at = Some(t0 + 2_000);
    fork_append_y.messages = vec![my.clone()];
    let fy_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: fork_append_y,
            delta: Some(IngestDeltaBase {
                base_message_count: 1,
                base_event_count: 0,
                base_msg_chain: cx,
                base_ev_chain: e0.clone(),
                expected_msg_chain: cxy.clone(),
                expected_ev_chain: e0.clone(),
            }),
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(fy_resp.session_revisions.get(&fork_x), Some(&1));

    let mut s_xy = base_f8.clone();
    s_xy.updated_at = Some(t0 + 3_000);
    s_xy.messages = vec![mx.clone(), my.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_xy,
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 1,
                prev_event_count: 0,
                prev_msg_chain: cz,
                prev_ev_chain: e0.clone(),
                prev_revision: Some(0),
            }),
        }],
    )
    .await;
    let mut back_z = base_f8.clone();
    back_z.updated_at = Some(t0 + 4_000);
    back_z.messages = vec![mz];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: back_z,
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 2,
                prev_event_count: 0,
                prev_msg_chain: cxy.clone(),
                prev_ev_chain: e0.clone(),
                prev_revision: Some(1),
            }),
        }],
    )
    .await;

    let mut delayed_c = base_f8;
    delayed_c.updated_at = Some(t0 + 5_000);
    delayed_c.messages = vec![mx.clone(), mc];
    let c_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: delayed_c,
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 2,
                prev_event_count: 0,
                prev_msg_chain: cxy,
                prev_ev_chain: e0.clone(),
                prev_revision: Some(1),
            }),
        }],
    )
    .await;
    let fork_c = c_resp.conflict_forks.get("s-r9-f8").cloned().unwrap();
    assert_ne!(fork_c, fork_x);
    assert_eq!(
        get_hit(&url, &token, &fork_x).await.messages[1].content,
        "turn_y_unique"
    );
    assert_eq!(
        get_hit(&url, &token, &fork_c).await.messages[1].content,
        "turn_c_other"
    );

    let pid_row = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT id, wrapped_dek FROM projects WHERE canonical_remote = $1",
            &[&repo],
        )
        .await
        .unwrap();
    let (pid, wdek): (String, Vec<u8>) = (pid_row.get(0), pid_row.get(1));
    let dek = kms.unwrap_dek(&wdek).unwrap();

    let m1 = mk_msg(1, t0, "m1");
    let m2 = mk_msg(2, t0 + 1_000, "m2");
    let m3 = mk_msg(3, t0 + 2_000, "m3");
    let c1 = advance_message_chain([0u8; 32], std::slice::from_ref(&m1));
    let c2 = advance_message_chain(c1, std::slice::from_ref(&m2));
    let c3 = advance_message_chain(c2, std::slice::from_ref(&m3));

    let mut s_f5 = make_sess("s-r9-f5", "codex", repo, t0, "F5", None, None, None, vec![]);
    s_f5.started_at = t0;
    s_f5.messages = vec![m1.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_f5.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut d2 = s_f5.clone();
    d2.updated_at = Some(t0 + 2_000);
    d2.messages = vec![m2.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: d2.clone(),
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
    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE session_blob_chunks SET encrypted_payload = $2
             WHERE project_id = $1 AND session_id = 's-r9-f5' AND kind = 'messages' AND chunk_seq = 1",
            &[&pid, &vec![0xdeu8, 0xad, 0xbe, 0xef]],
        )
        .await
        .unwrap();

    let mut d3 = s_f5.clone();
    d3.updated_at = Some(t0 + 3_000);
    d3.messages = vec![m3.clone()];
    let r_d3 = send_v2(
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
                expected_ev_chain: e0.clone(),
            }),
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(r_d3.needs_full_resync, vec!["s-r9-f5".to_string()]);
    assert!(r_d3.accepted_ids.is_empty());

    let r_dup_d2 = send_v2(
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
    .await;
    assert_eq!(r_dup_d2.needs_full_resync, vec!["s-r9-f5".to_string()]);

    let mut empty_old = s_f5.clone();
    empty_old.updated_at = Some(t0);
    empty_old.messages = vec![];
    let r_empty = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: empty_old,
            delta: Some(IngestDeltaBase {
                base_message_count: 2,
                base_event_count: 0,
                base_msg_chain: chain_to_hex(c2),
                base_ev_chain: e0.clone(),
                expected_msg_chain: chain_to_hex(c2),
                expected_ev_chain: e0.clone(),
            }),
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(r_empty.needs_full_resync, vec!["s-r9-f5".to_string()]);

    let mut full_f5 = s_f5;
    full_f5.updated_at = Some(t0 + 4_000);
    full_f5.messages = vec![m1.clone(), m2.clone(), m3.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: full_f5,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(get_hit(&url, &token, "s-r9-f5").await.messages.len(), 3);

    let mut s_f9 = make_sess("s-r9-f9", "codex", repo, t0, "F9", None, None, None, vec![]);
    s_f9.started_at = t0;
    s_f9.messages = vec![m1.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_f9.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut f9_d2 = s_f9.clone();
    f9_d2.updated_at = Some(t0 + 1_000);
    f9_d2.messages = vec![m2.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: f9_d2,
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
    let mut f9_d3 = s_f9.clone();
    f9_d3.updated_at = Some(t0 + 2_000);
    f9_d3.messages = vec![m3.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: f9_d3,
            delta: Some(IngestDeltaBase {
                base_message_count: 2,
                base_event_count: 0,
                base_msg_chain: chain_to_hex(c2),
                base_ev_chain: e0.clone(),
                expected_msg_chain: chain_to_hex(c3),
                expected_ev_chain: e0.clone(),
            }),
            replace_base: None,
        }],
    )
    .await;
    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE sessions SET encrypted_header = $2 WHERE project_id = $1 AND session_id = 's-r9-f9'",
            &[&pid, &vec![0xbau8, 0xad, 0xf0, 0x0d]],
        )
        .await
        .unwrap();
    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE session_blob_chunks SET encrypted_payload = $2
             WHERE project_id = $1 AND session_id = 's-r9-f9' AND kind = 'messages' AND chunk_seq = 1",
            &[&pid, &vec![0xdeu8, 0xad, 0xbe, 0xef]],
        )
        .await
        .unwrap();
    let mut f9_short = s_f9;
    f9_short.updated_at = Some(t0 + 50_000);
    f9_short.messages = vec![m1.clone()];
    let f9_res = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: f9_short,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert!(f9_res.conflict_forks.contains_key("s-r9-f9"));
    let chunk2_bytes: Vec<u8> = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT encrypted_payload FROM session_blob_chunks
             WHERE project_id = $1 AND session_id = 's-r9-f9' AND kind = 'messages' AND chunk_seq = 2",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0);
    let dec_c2 = decrypt_blob(
        &dek,
        &session_chunk_aad(&tid, &pid, "s-r9-f9", "messages", 2),
        &chunk2_bytes,
    )
    .unwrap();
    let msgs_c2: Vec<TeamMessage> = serde_json::from_slice(&dec_c2).unwrap();
    assert_eq!(msgs_c2[0].content, "m3");

    let mut s_meta = make_sess(
        "s-r9-meta",
        "codex",
        repo,
        t0,
        "Old Title",
        Some("Old Summary"),
        Some("feat/old"),
        Some("aaaa1111"),
        vec![],
    );
    s_meta.started_at = t0;
    s_meta.messages = vec![m1.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_meta.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut meta_d2 = s_meta.clone();
    meta_d2.title = "New Title".into();
    meta_d2.summary = Some("New Summary".into());
    meta_d2.git_branch = Some("feat/new".into());
    meta_d2.head_commit = Some("bbbb2222".into());
    meta_d2.updated_at = Some(t0 + 9_000);
    meta_d2.messages = vec![m2.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: meta_d2,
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
    .await;
    let mut older_full = s_meta;
    older_full.updated_at = Some(t0);
    older_full.messages = vec![m1, m2];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: older_full,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let hit = get_hit(&url, &token, "s-r9-meta").await;
    assert_eq!(hit.title.as_deref(), Some("New Title"));
    assert_eq!(hit.excerpt.as_deref(), Some("New Summary"));
    let meta_row = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT git_branch, head_commit FROM sessions WHERE project_id = $1 AND session_id = 's-r9-meta'",
            &[&pid],
        )
        .await
        .unwrap();
    let gb: Option<String> = meta_row.get(0);
    let hc: Option<String> = meta_row.get(1);
    assert_eq!(gb.as_deref(), Some("feat/new"));
    assert_eq!(hc.as_deref(), Some("bbbb2222"));
    let rem_chunks: i64 = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT COUNT(*) FROM session_blob_chunks WHERE project_id = $1 AND session_id = 's-r9-meta'",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(rem_chunks, 0);
}
