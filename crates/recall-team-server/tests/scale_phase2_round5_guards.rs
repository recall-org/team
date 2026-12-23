#[allow(dead_code)]
mod scale_support;

use std::sync::Arc;
use std::time::Duration;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::DbPool;
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use scale_support::{create_group, enable_repo, file_ev, make_sess, post_json, test_db_url};
use team_proto::api::{
    IngestDeltaBase, IngestReplaceBase, IngestV2BatchRequest, IngestV2BatchResponse,
    IngestV2SessionEntry, advance_event_chain, advance_message_chain, chain_to_hex,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;

async fn setup_r5(prefix: &str) -> Option<(String, DbPool, String)> {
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

async fn get_session_hits(
    url: &str,
    token: &str,
    sid: &str,
) -> Vec<team_proto::federation::TeamHit> {
    let (st, txt) = post_json(
        format!("{url}/v1/query"),
        Some(token.into()),
        TeamQueryRequest::GetSession {
            session_id: sid.into(),
        },
    )
    .await;
    assert_eq!(st, 200, "get_session failed: {txt}");
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&txt).unwrap() else {
        panic!("expected Hits: {txt}");
    };
    hits
}

async fn search_msg_ids(url: &str, token: &str, query: &str) -> Vec<String> {
    let (st, txt) = post_json(
        format!("{url}/v1/query"),
        Some(token.into()),
        TeamQueryRequest::SearchMessages {
            query: query.into(),
            session_id: None,
            limit: Some(20),
        },
    )
    .await;
    assert_eq!(st, 200, "search_messages failed: {txt}");
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&txt).unwrap() else {
        panic!("expected Hits: {txt}");
    };
    hits.into_iter().map(|h| h.session_id).collect()
}

#[tokio::test]
async fn conflict_fork_preserves_concurrent_and_lost_checkpoint_branches_and_retracts_cleanly() {
    let Some((url, _pool, token)) = setup_r5("p2r5fork").await else {
        return;
    };
    let repo = "github.com/acme/fork-zero-loss";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let e0 = chain_to_hex([0u8; 32]);

    let m1 = mk_msg(1, t0, "shared_root_alpha");
    let m2 = mk_msg(2, t0 + 1_000, "shared_reply_beta");
    let ma3 = mk_msg(3, t0 + 2_000, "laptop_alpha_unique_turn");
    let mb3 = mk_msg(3, t0 + 3_000, "laptop_bravo_unique_turn");
    let mb4 = mk_msg(4, t0 + 4_000, "laptop_bravo_stateless_followup");
    let mb5 = mk_msg(5, t0 + 5_000, "laptop_bravo_delta_followup");

    let mut base = make_sess(
        "s-fork",
        "codex",
        repo,
        t0 + 2_000,
        "Concurrent Work",
        None,
        None,
        None,
        vec![],
    );
    base.started_at = t0;
    base.messages = vec![m1.clone(), m2.clone(), ma3.clone()];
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

    let mut prefix_only = base.clone();
    prefix_only.updated_at = Some(t0 + 2_500);
    prefix_only.messages = vec![m1.clone(), m2.clone()];
    let pref_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: prefix_only,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(pref_resp.skipped_stale_ids, vec!["s-fork".to_string()]);
    assert!(pref_resp.conflict_forks.is_empty());

    let mut b3 = base.clone();
    b3.updated_at = Some(t0 + 3_000);
    b3.messages = vec![m1.clone(), m2.clone(), mb3.clone()];
    let r_b3 = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: b3,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let fork_sid = r_b3.conflict_forks.get("s-fork").cloned().unwrap();
    assert!(fork_sid.starts_with("s-fork~fork-"));

    let mut b4 = base.clone();
    b4.updated_at = Some(t0 + 4_000);
    b4.messages = vec![m1.clone(), m2.clone(), mb3.clone(), mb4.clone()];
    let r_b4 = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: b4.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(r_b4.conflict_forks.get("s-fork"), Some(&fork_sid));

    let c4 = advance_message_chain([0u8; 32], &b4.messages);
    let c5 = advance_message_chain(c4, std::slice::from_ref(&mb5));
    let mut b5_delta = base.clone();
    b5_delta.session_id = fork_sid.clone();
    b5_delta.updated_at = Some(t0 + 5_000);
    b5_delta.messages = vec![mb5.clone()];
    let r_b5 = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: b5_delta,
            delta: Some(IngestDeltaBase {
                base_message_count: 4,
                base_event_count: 0,
                base_msg_chain: chain_to_hex(c4),
                base_ev_chain: e0.clone(),
                expected_msg_chain: chain_to_hex(c5),
                expected_ev_chain: e0.clone(),
            }),
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(r_b5.accepted_ids, vec![fork_sid.clone()]);

    let a_hits = get_session_hits(&url, &token, "s-fork").await;
    assert_eq!(a_hits[0].messages.len(), 3);
    assert_eq!(a_hits[0].messages[2].content, "laptop_alpha_unique_turn");
    let b_hits = get_session_hits(&url, &token, &fork_sid).await;
    assert_eq!(b_hits[0].messages.len(), 5);
    assert_eq!(
        b_hits[0].title.as_deref(),
        Some("Concurrent Work (conflict fork)")
    );
    assert_eq!(b_hits[0].messages[4].content, "laptop_bravo_delta_followup");
    assert_eq!(
        search_msg_ids(&url, &token, "laptop_bravo_delta_followup").await,
        vec![fork_sid.clone()]
    );

    let (ret_st, ret_txt) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::RetractSession {
            session_id: "s-fork".into(),
        },
    )
    .await;
    assert_eq!(ret_st, 200, "retract failed: {ret_txt}");
    assert!(get_session_hits(&url, &token, "s-fork").await.is_empty());
    assert!(get_session_hits(&url, &token, &fork_sid).await.is_empty());

    let mut reingest_fork = base;
    reingest_fork.session_id = fork_sid.clone();
    let re_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: reingest_fork,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(re_resp.skipped_retracted_ids, vec![fork_sid]);

    let mut lost_cp = make_sess(
        "s-lostcp",
        "claude",
        repo,
        t0 + 4_000,
        "Lost CP",
        None,
        None,
        None,
        vec![],
    );
    lost_cp.started_at = t0;
    lost_cp.messages = vec![
        m1.clone(),
        m2.clone(),
        mk_msg(3, t0 + 2_000, "pre_rewind_turn3"),
        mk_msg(4, t0 + 3_000, "pre_rewind_turn4"),
    ];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: lost_cp.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;

    let mut rewound_no_cas = lost_cp;
    rewound_no_cas.updated_at = Some(t0 + 6_000);
    rewound_no_cas.messages = vec![m1, m2, mk_msg(3, t0 + 6_000, "post_rewind_no_cas_turn3")];
    let rw_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: rewound_no_cas,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let rw_fork = rw_resp.conflict_forks.get("s-lostcp").cloned().unwrap();
    assert_eq!(
        get_session_hits(&url, &token, "s-lostcp").await[0]
            .messages
            .len(),
        4
    );
    let rw_msgs = get_session_hits(&url, &token, &rw_fork).await[0]
        .messages
        .clone();
    assert_eq!(rw_msgs.len(), 3);
    assert_eq!(rw_msgs[2].content, "post_rewind_no_cas_turn3");
}

#[tokio::test]
async fn delta_tombstones_mixed_cas_precision_and_corrupt_header_healing() {
    let Some((url, pool, token)) = setup_r5("p2r5guard").await else {
        return;
    };
    let repo = "github.com/acme/round5-guards";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let e0 = chain_to_hex([0u8; 32]);

    let m1 = mk_msg(1, t0, "m1");
    let m2 = mk_msg(2, t0 + 1_000, "m2");
    let m3 = mk_msg(3, t0 + 2_000, "old_m3");
    let m4 = mk_msg(4, t0 + 3_000, "old_m4");
    let mut s_dt = make_sess(
        "s-delta-tomb",
        "codex",
        repo,
        t0 + 3_000,
        "Delta Tomb",
        None,
        None,
        None,
        vec![],
    );
    s_dt.started_at = t0;
    s_dt.messages = vec![m1.clone(), m2.clone(), m3.clone(), m4.clone()];
    let c2 = advance_message_chain([0u8; 32], &[m1.clone(), m2.clone()]);
    let c3 = advance_message_chain(c2, std::slice::from_ref(&m3));
    let c4 = advance_message_chain(c3, std::slice::from_ref(&m4));
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_dt.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;

    let mut rw_dt = s_dt.clone();
    rw_dt.updated_at = Some(t0 + 4_000);
    rw_dt.messages = vec![m1.clone(), m2.clone()];
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: rw_dt,
                delta: None,
                replace_base: Some(IngestReplaceBase {
                    prev_message_count: 4,
                    prev_event_count: 0,
                    prev_msg_chain: chain_to_hex(c4),
                    prev_ev_chain: e0.clone(),
                    prev_revision: None,
                }),
            }],
        )
        .await
        .accepted_ids,
        vec!["s-delta-tomb".to_string()]
    );

    let mut stale_delta_pair = s_dt.clone();
    stale_delta_pair.updated_at = Some(t0 + 10_000);
    stale_delta_pair.messages = vec![m3.clone(), m4.clone()];
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: stale_delta_pair,
                delta: Some(IngestDeltaBase {
                    base_message_count: 2,
                    base_event_count: 0,
                    base_msg_chain: chain_to_hex(c2),
                    base_ev_chain: e0.clone(),
                    expected_msg_chain: chain_to_hex(c4),
                    expected_ev_chain: e0.clone(),
                }),
                replace_base: None,
            }],
        )
        .await
        .skipped_stale_ids,
        vec!["s-delta-tomb".to_string()]
    );

    let mut stale_delta_one = s_dt.clone();
    stale_delta_one.updated_at = Some(t0 + 11_000);
    stale_delta_one.messages = vec![m3];
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: stale_delta_one,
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
        .await
        .skipped_stale_ids,
        vec!["s-delta-tomb".to_string()]
    );

    let m3_fresh = mk_msg(3, t0 + 12_000, "fresh_post_rewind_m3");
    let c3_fresh = advance_message_chain(c2, std::slice::from_ref(&m3_fresh));
    let mut fresh_delta = s_dt;
    fresh_delta.updated_at = Some(t0 + 12_000);
    fresh_delta.messages = vec![m3_fresh];
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: fresh_delta,
                delta: Some(IngestDeltaBase {
                    base_message_count: 2,
                    base_event_count: 0,
                    base_msg_chain: chain_to_hex(c2),
                    base_ev_chain: e0.clone(),
                    expected_msg_chain: chain_to_hex(c3_fresh),
                    expected_ev_chain: e0,
                }),
                replace_base: None,
            }],
        )
        .await
        .accepted_ids,
        vec!["s-delta-tomb".to_string()]
    );
    let dt_msgs = get_session_hits(&url, &token, "s-delta-tomb").await[0]
        .messages
        .clone();
    assert_eq!(dt_msgs.len(), 3);
    assert_eq!(dt_msgs[2].content, "fresh_post_rewind_m3");

    let ev1 = file_ev(1, "src/one.rs");
    let ev2 = file_ev(2, "src/old_two.rs");
    let ev2_new = file_ev(2, "src/new_two.rs");
    let mut mixed = make_sess(
        "s-mixed",
        "codex",
        repo,
        t0 + 2_000,
        "Mixed CAS",
        None,
        None,
        None,
        vec![ev1.clone(), ev2.clone()],
    );
    mixed.started_at = t0;
    mixed.messages = vec![m1.clone(), m2.clone()];
    let prev_ec = advance_event_chain([0u8; 32], &mixed.events);
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: mixed.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;

    let m3_mix = mk_msg(3, t0 + 3_000, "mixed_m3");
    let mut mixed_cas = mixed.clone();
    mixed_cas.updated_at = Some(t0 + 3_000);
    mixed_cas.messages = vec![m1.clone(), m2.clone(), m3_mix.clone()];
    mixed_cas.events = vec![ev1.clone(), ev2_new.clone()];
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: mixed_cas,
                delta: None,
                replace_base: Some(IngestReplaceBase {
                    prev_message_count: 2,
                    prev_event_count: 2,
                    prev_msg_chain: chain_to_hex(c2),
                    prev_ev_chain: chain_to_hex(prev_ec),
                    prev_revision: None,
                }),
            }],
        )
        .await
        .accepted_ids,
        vec!["s-mixed".to_string()]
    );

    let m4_mix = mk_msg(4, t0 + 4_000, "mixed_m4");
    let mut mixed_next = mixed;
    mixed_next.updated_at = Some(t0 + 4_000);
    mixed_next.messages = vec![m1.clone(), m2.clone(), m3_mix, m4_mix];
    mixed_next.events = vec![ev1, ev2_new];
    let mixed_next_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: mixed_next,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(mixed_next_resp.accepted_ids, vec!["s-mixed".to_string()]);
    assert!(mixed_next_resp.conflict_forks.is_empty());
    assert_eq!(
        get_session_hits(&url, &token, "s-mixed").await[0]
            .messages
            .len(),
        4
    );

    let mut heal = make_sess(
        "s-heal",
        "codex",
        repo,
        t0 + 8_000,
        "Heal Header",
        None,
        None,
        None,
        vec![],
    );
    heal.started_at = t0;
    heal.messages = vec![m1, m2];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: heal.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;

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
        db.execute(
            "UPDATE sessions SET encrypted_header = $3
             WHERE project_id = $1 AND session_id = $2",
            &[&pid, &"s-heal", &vec![0xbau8, 0xad, 0xf0, 0x0d]],
        )
        .await
        .unwrap();
    }

    let mut older_exact = heal;
    older_exact.updated_at = Some(t0 + 2_000);
    let heal_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: older_exact,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(heal_resp.accepted_ids, vec!["s-heal".to_string()]);
    let healed_hits = get_session_hits(&url, &token, "s-heal").await;
    assert_eq!(healed_hits.len(), 1);
    assert_eq!(healed_hits[0].messages.len(), 2);
}
