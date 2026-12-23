#[allow(dead_code)]
mod scale_support;

use std::sync::Arc;
use std::time::Duration;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::DbPool;
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use scale_support::{create_group, enable_repo, make_sess, post_json, test_db_url};
use team_proto::api::{
    IngestDeltaBase, IngestEventPayload, IngestReplaceBase, IngestV2BatchRequest,
    IngestV2BatchResponse, IngestV2SessionEntry, advance_message_chain, chain_to_hex,
};
use team_proto::federation::{TeamHit, TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;

async fn setup_r11(prefix: &str) -> Option<(String, DbPool, String)> {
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
        kms,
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
    Some((url, pool, owner.admin_token))
}

fn mk_msg(seq: u32, role: &str, ts: i64, text: &str) -> TeamMessage {
    TeamMessage {
        seq,
        role: role.into(),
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

async fn get_hit(url: &str, token: &str, sid: &str) -> TeamHit {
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
async fn round11_same_chunk_stale_header_multi_branch_cas_and_user_excerpt_priority() {
    let Some((url, pool, token)) = setup_r11("p2r11a").await else {
        return;
    };
    let repo = "github.com/acme/round11-core";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let e0 = chain_to_hex([0u8; 32]);
    let pid: String = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT id FROM projects WHERE canonical_remote = $1",
            &[&repo],
        )
        .await
        .unwrap()
        .get(0);

    let ma = mk_msg(1, "user", t0, "turn_a");
    let mb = mk_msg(2, "assistant", t0 + 1_000, "turn_b_must_survive");
    let mc = mk_msg(2, "assistant", t0 + 2_000, "turn_c_divergent");
    let ca = chain_to_hex(advance_message_chain([0u8; 32], std::slice::from_ref(&ma)));

    let mut s_f9 = make_sess(
        "s-r11-f9",
        "codex",
        repo,
        t0,
        "F9",
        None,
        None,
        None,
        vec![],
    );
    s_f9.started_at = t0;
    s_f9.messages = vec![ma.clone()];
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
    let hdr_a: Vec<u8> = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT encrypted_header FROM sessions WHERE project_id = $1 AND session_id = 's-r11-f9'",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0);
    let mut s_ab = s_f9.clone();
    s_ab.updated_at = Some(t0 + 1_000);
    s_ab.messages = vec![ma.clone(), mb.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_ab,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE sessions SET encrypted_header = $2 WHERE project_id = $1 AND session_id = 's-r11-f9'",
            &[&pid, &hdr_a],
        )
        .await
        .unwrap();
    let mut s_ac = s_f9;
    s_ac.updated_at = Some(t0 + 5_000);
    s_ac.messages = vec![ma.clone(), mc];
    let f9_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_ac,
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 1,
                prev_event_count: 0,
                prev_msg_chain: ca,
                prev_ev_chain: e0.clone(),
                prev_revision: Some(0),
            }),
        }],
    )
    .await;
    let f9_fork = f9_resp.conflict_forks.get("s-r11-f9").cloned().unwrap();
    assert_eq!(
        get_hit(&url, &token, &f9_fork).await.messages[1].content,
        "turn_c_divergent"
    );
    let mut s_ab_heal = make_sess(
        "s-r11-f9",
        "codex",
        repo,
        t0,
        "F9",
        None,
        None,
        None,
        vec![],
    );
    s_ab_heal.started_at = t0;
    s_ab_heal.updated_at = Some(t0 + 6_000);
    s_ab_heal.messages = vec![ma, mb];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_ab_heal,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(
        get_hit(&url, &token, "s-r11-f9").await.messages[1].content,
        "turn_b_must_survive"
    );

    let m_root = mk_msg(1, "user", t0, "root_msg");
    let m_fa = mk_msg(2, "assistant", t0 + 1_000, "primary_branch_a");
    let m_fb = mk_msg(2, "assistant", t0 + 2_000, "fork_branch_b");
    let m_fc = mk_msg(3, "user", t0 + 3_000, "fork_branch_c");
    let c_root_a = chain_to_hex(advance_message_chain(
        [0u8; 32],
        &[m_root.clone(), m_fa.clone()],
    ));
    let mut s_f7 = make_sess(
        "s-r11-f7",
        "codex",
        repo,
        t0,
        "F7",
        None,
        None,
        None,
        vec![],
    );
    s_f7.started_at = t0;
    s_f7.messages = vec![m_root.clone(), m_fa];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_f7.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut s_f7_b = s_f7.clone();
    s_f7_b.updated_at = Some(t0 + 2_000);
    s_f7_b.messages = vec![m_root.clone(), m_fb.clone()];
    let f7_b_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_f7_b,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let f7_fork = f7_b_resp.conflict_forks.get("s-r11-f7").cloned().unwrap();

    let f7_resync_a = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_f7.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert!(
        f7_resync_a
            .multi_branch_ids
            .contains(&"s-r11-f7".to_string())
    );
    let rev_a = *f7_resync_a.session_revisions.get("s-r11-f7").unwrap();

    let mut s_f7_bc = s_f7;
    s_f7_bc.updated_at = Some(t0 + 3_000);
    s_f7_bc.messages = vec![m_root, m_fb, m_fc];
    let f7_cas_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_f7_bc,
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 2,
                prev_event_count: 0,
                prev_msg_chain: c_root_a,
                prev_ev_chain: e0.clone(),
                prev_revision: Some(rev_a),
            }),
        }],
    )
    .await;
    assert_eq!(f7_cas_resp.conflict_forks.get("s-r11-f7"), Some(&f7_fork));
    assert_eq!(
        get_hit(&url, &token, "s-r11-f7").await.messages[1].content,
        "primary_branch_a"
    );
    let fork_hit = get_hit(&url, &token, &f7_fork).await;
    assert_eq!(fork_hit.messages.len(), 3);
    assert_eq!(fork_hit.messages[2].content, "fork_branch_c");

    let m_asst = mk_msg(1, "assistant", t0, "assistant boot banner");
    let m_user = mk_msg(2, "user", t0 + 1_000, "first real user question");
    let c_asst = advance_message_chain([0u8; 32], std::slice::from_ref(&m_asst));
    let c_asst_user = advance_message_chain(c_asst, std::slice::from_ref(&m_user));
    let mut s_f17 = make_sess(
        "s-r11-f17",
        "codex",
        repo,
        t0,
        "F17",
        Some("Old Summary"),
        None,
        None,
        vec![],
    );
    s_f17.started_at = t0;
    s_f17.messages = vec![m_asst];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_f17.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut d_f17 = s_f17;
    d_f17.summary = None;
    d_f17.updated_at = Some(t0 + 2_000);
    d_f17.messages = vec![m_user];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: d_f17,
            delta: Some(IngestDeltaBase {
                base_message_count: 1,
                base_event_count: 0,
                base_msg_chain: chain_to_hex(c_asst),
                base_ev_chain: e0.clone(),
                expected_msg_chain: chain_to_hex(c_asst_user),
                expected_ev_chain: e0,
            }),
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(
        get_hit(&url, &token, "s-r11-f17").await.excerpt.as_deref(),
        Some("first real user question")
    );
}

#[tokio::test]
async fn p2_r16_mixed_cas_batch_order_independent() {
    let Some((url, _pool, token)) = setup_r11("r16cas").await else {
        return;
    };
    let repo = "https://github.com/acme/r16-cas";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let e0 = chain_to_hex([0u8; 32]);
    let ma = mk_msg(1, "user", t0, "cas_a");
    let mb = mk_msg(2, "assistant", t0 + 1_000, "cas_b_orig");
    let mx = mk_msg(2, "assistant", t0 + 2_000, "cas_x_div");
    let c_ab = chain_to_hex(advance_message_chain([0u8; 32], &[ma.clone(), mb.clone()]));
    let cases = [
        ("s-r16-sn-sl", true, false, false),
        ("s-r16-sn-ls", true, false, true),
        ("s-r16-ns-sl", false, true, false),
        ("s-r16-ns-ls", false, true, true),
        ("s-r16-ss-sl", true, true, false),
        ("s-r16-ss-ls", true, true, true),
    ];
    for (sid, short_has_cas, long_has_cas, long_first) in cases {
        let mut s_orig = make_sess(
            sid,
            "claude-code",
            repo,
            t0 + 1_000,
            "Orig",
            None,
            None,
            None,
            vec![],
        );
        s_orig.started_at = t0;
        s_orig.messages = vec![ma.clone(), mb.clone()];
        let r_init = send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: s_orig.clone(),
                delta: None,
                replace_base: None,
            }],
        )
        .await;
        assert_eq!(r_init.accepted, 1);
        let cas = IngestReplaceBase {
            prev_message_count: 2,
            prev_event_count: 0,
            prev_msg_chain: c_ab.clone(),
            prev_ev_chain: e0.clone(),
            prev_revision: r_init.session_revisions.get(sid).copied(),
        };
        let mut s_short = s_orig.clone();
        s_short.updated_at = Some(t0 + 3_000);
        s_short.messages = vec![ma.clone()];
        let mut s_long = s_orig;
        s_long.updated_at = Some(t0 + 4_000);
        s_long.messages = vec![ma.clone(), mx.clone()];
        let e_short = IngestV2SessionEntry {
            session: s_short,
            delta: None,
            replace_base: short_has_cas.then(|| cas.clone()),
        };
        let e_long = IngestV2SessionEntry {
            session: s_long,
            delta: None,
            replace_base: long_has_cas.then_some(cas),
        };
        let batch = if long_first {
            vec![e_long, e_short]
        } else {
            vec![e_short, e_long]
        };
        let r_mix = send_v2(&url, &token, repo, batch).await;
        let orig_hit = get_hit(&url, &token, sid).await;
        if short_has_cas && long_has_cas {
            assert_eq!(r_mix.accepted_ids, vec![sid.to_string()], "{sid}");
            assert!(r_mix.conflict_fork_ids.is_empty(), "{sid}");
            assert_eq!(orig_hit.messages[1].content, "cas_x_div", "{sid}");
        } else {
            assert_eq!(r_mix.conflict_fork_ids.len(), 1, "{sid}");
            assert!(r_mix.conflict_forks.contains_key(sid), "{sid}");
            assert_eq!(orig_hit.messages[1].content, "cas_b_orig", "{sid}");
            let fork_hit = get_hit(&url, &token, &r_mix.conflict_fork_ids[0]).await;
            assert_eq!(fork_hit.messages[1].content, "cas_x_div", "{sid}");
        }
    }

    let perms = [
        ("pql", [0usize, 1, 2]),
        ("plq", [0, 2, 1]),
        ("qpl", [1, 0, 2]),
        ("qlp", [1, 2, 0]),
        ("lpq", [2, 0, 1]),
        ("lqp", [2, 1, 0]),
    ];
    for (label, perm) in perms {
        let sid = format!("s-r17-{label}");
        let ev_path = format!("src/{sid}.rs");
        let ev = IngestEventPayload {
            seq: 1,
            kind: "file_edit".into(),
            target: Some(ev_path.clone()),
            files: vec![ev_path.clone()],
        };
        let mut s_orig = make_sess(
            &sid,
            "claude-code",
            repo,
            t0 + 1_000,
            "Orig",
            None,
            None,
            None,
            vec![],
        );
        s_orig.started_at = t0;
        s_orig.messages = vec![ma.clone(), mb.clone()];
        let r_init = send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: s_orig.clone(),
                delta: None,
                replace_base: None,
            }],
        )
        .await;
        let cas = IngestReplaceBase {
            prev_message_count: 2,
            prev_event_count: 0,
            prev_msg_chain: c_ab.clone(),
            prev_ev_chain: e0.clone(),
            prev_revision: r_init.session_revisions.get(&sid).copied(),
        };
        let mut sp = s_orig.clone();
        sp.title = "TitleP".into();
        sp.updated_at = Some(t0 + 3_000);
        sp.messages = vec![ma.clone(), mx.clone()];
        let mut sq = s_orig.clone();
        sq.title = "TitleQ".into();
        sq.updated_at = Some(t0 + 3_500);
        sq.messages = vec![ma.clone()];
        sq.events = vec![ev.clone()];
        let mut sl = s_orig;
        sl.title = "TitleL".into();
        sl.updated_at = Some(t0 + 4_000);
        sl.messages = vec![ma.clone(), mx.clone()];
        sl.events = vec![ev];
        let trio = [sp, sq, sl];
        let batch: Vec<IngestV2SessionEntry> = perm
            .into_iter()
            .map(|i| IngestV2SessionEntry {
                session: trio[i].clone(),
                delta: None,
                replace_base: Some(cas.clone()),
            })
            .collect();
        let r_trio = send_v2(&url, &token, repo, batch).await;
        assert_eq!(r_trio.accepted_ids, vec![sid.clone()], "{sid}");
        assert!(r_trio.conflict_fork_ids.is_empty(), "{sid}");
        let hit = get_hit(&url, &token, &sid).await;
        assert_eq!(hit.title.as_deref(), Some("TitleL"), "{sid}");
        assert_eq!(hit.messages[1].content, "cas_x_div", "{sid}");
        let (st, txt) = post_json(
            format!("{url}/v1/query"),
            Some(token.clone()),
            TeamQueryRequest::FileHistory {
                path: ev_path,
                repo_remote: Some(repo.into()),
                limit: Some(10),
            },
        )
        .await;
        assert_eq!(st, 200, "{sid}: {txt}");
        let TeamQueryResponse::Hits { hits } = serde_json::from_str(&txt).unwrap() else {
            panic!("{sid}: expected Hits: {txt}");
        };
        assert_eq!(hits.len(), 1, "{sid}");
        assert_eq!(hits[0].session_id, sid);
    }
}
