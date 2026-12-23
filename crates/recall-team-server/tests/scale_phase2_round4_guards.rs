#[allow(dead_code)]
mod scale_support;

use std::sync::Arc;
use std::time::Duration;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{
    LocalEnvelopeKms, encrypt_blob, generate_random_32, now_ms, session_aad,
};
use recall_team_server::db::DbPool;
use recall_team_server::ingest::EncryptedHeader;
use recall_team_server::kms::KmsProvider;
use recall_team_server::lineage_queue::drain_jobs_within_budget;
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use scale_support::{
    create_group, enable_repo, file_ev, ingest, make_sess, post_json, test_db_url,
};
use team_proto::api::{
    IngestDeltaBase, IngestReplaceBase, IngestV2BatchRequest, IngestV2BatchResponse,
    IngestV2SessionEntry, advance_event_chain, advance_message_chain, chain_to_hex,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;

async fn setup_r4(
    prefix: &str,
) -> Option<(
    String,
    DbPool,
    Arc<LocalEnvelopeKms>,
    Arc<AppState>,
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
    let state = AppState::with_options(
        pool.clone(),
        Arc::clone(&kms),
        Duration::from_secs(300),
        None,
        Some(url.clone()),
    )
    .unwrap();
    let app = build_router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    create_group(&url, &owner.admin_token, "github.com/acme").await;
    Some((url, pool, kms, state, owner.admin_token, owner.tenant_id))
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

async fn get_session_msgs(url: &str, token: &str, sid: &str) -> Vec<TeamMessage> {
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
async fn partial_corruption_preserves_intact_messages_and_counts() {
    let Some((url, pool, kms, _state, token, tid)) = setup_r4("p2corrupt").await else {
        return;
    };
    let repo = "github.com/acme/partial-corrupt";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let m1 = mk_msg(1, t0, "intact_1");
    let m2 = mk_msg(2, t0 + 1_000, "intact_2");
    let m3 = mk_msg(3, t0 + 2_000, "intact_3");
    let e1 = file_ev(1, "src/a.rs");
    let e2 = file_ev(2, "src/b.rs");

    let mut seed = make_sess(
        "s-part",
        "codex",
        repo,
        t0 + 2_000,
        "Part",
        None,
        None,
        None,
        vec![e1.clone(), e2.clone()],
    );
    seed.started_at = t0;
    seed.messages = vec![m1.clone(), m2.clone(), m3.clone()];
    ingest(&url, &token, repo, vec![seed.clone()]).await;

    {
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
        let legacy_hdr = EncryptedHeader {
            title: "Part".into(),
            message_count: Some(3),
            event_count: Some(2),
            msg_chain: None,
            ev_chain: None,
            ..EncryptedHeader::default()
        };
        let enc_hdr = encrypt_blob(
            &dek,
            &session_aad(&tid, &pid, "s-part", "header"),
            &serde_json::to_vec(&legacy_hdr).unwrap(),
        )
        .unwrap();
        db.execute(
            "UPDATE sessions SET encrypted_header = $3, encrypted_events = $4
             WHERE project_id = $1 AND session_id = $2",
            &[&pid, &"s-part", &enc_hdr, &vec![0xbau8, 0xad, 0xf0, 0x0d]],
        )
        .await
        .unwrap();
    }

    let mut shrunk = seed.clone();
    shrunk.updated_at = Some(t0 + 5_000);
    shrunk.messages = vec![m1.clone()];
    shrunk.events = vec![];
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: shrunk,
                delta: None,
                replace_base: None,
            }]
        )
        .await
        .skipped_stale_ids,
        vec!["s-part".to_string()]
    );

    let mut divergent = seed.clone();
    divergent.updated_at = Some(t0 + 6_000);
    divergent.messages = vec![mk_msg(1, t0, "wiped_1"), m2.clone(), m3.clone()];
    divergent.events = vec![e1.clone(), e2.clone()];
    let div_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: divergent,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let part_fork = div_resp
        .conflict_forks
        .get("s-part")
        .expect("divergent branch under partial corruption must be preserved as a fork");
    assert_eq!(
        get_session_msgs(&url, &token, part_fork).await[0].content,
        "wiped_1"
    );

    let mut healed = seed;
    healed.updated_at = Some(t0 + 7_000);
    healed.messages = vec![m1, m2, m3, mk_msg(4, t0 + 7_000, "intact_4")];
    healed.events = vec![e1, e2];
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: healed,
                delta: None,
                replace_base: None,
            }]
        )
        .await
        .accepted_ids,
        vec!["s-part".to_string()]
    );
    let msgs = get_session_msgs(&url, &token, "s-part").await;
    assert_eq!(msgs.len(), 4);
    assert_eq!(msgs[0].content, "intact_1");
    assert_eq!(msgs[3].content, "intact_4");
}

#[tokio::test]
async fn two_device_append_conflict_and_rewind_tombstones_prevent_loss() {
    let Some((url, pool, _kms, state, token, tid)) = setup_r4("p2cas2").await else {
        return;
    };
    let repo = "github.com/acme/cas-conflict";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let m1 = mk_msg(1, t0, "m1");
    let m2 = mk_msg(2, t0 + 1_000, "m2");
    let ma = mk_msg(3, t0 + 2_000, "device_a_turn");
    let mb = mk_msg(3, t0 + 3_000, "device_b_turn");
    let e0 = chain_to_hex([0u8; 32]);

    let mut base = make_sess(
        "s-2dev",
        "codex",
        repo,
        t0 + 1_000,
        "Dev",
        None,
        None,
        None,
        vec![],
    );
    base.started_at = t0;
    base.messages = vec![m1.clone(), m2.clone()];
    let c2 = advance_message_chain([0u8; 32], &base.messages);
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

    let ca = advance_message_chain(c2, std::slice::from_ref(&ma));
    let mut da = base.clone();
    da.updated_at = Some(t0 + 2_000);
    da.messages = vec![ma.clone()];
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: da,
                delta: Some(IngestDeltaBase {
                    base_message_count: 2,
                    base_event_count: 0,
                    base_msg_chain: chain_to_hex(c2),
                    base_ev_chain: e0.clone(),
                    expected_msg_chain: chain_to_hex(ca),
                    expected_ev_chain: e0.clone(),
                }),
                replace_base: None,
            }]
        )
        .await
        .accepted_ids,
        vec!["s-2dev".to_string()]
    );

    let mut fb = base;
    fb.updated_at = Some(t0 + 5_000);
    fb.messages = vec![m1.clone(), m2.clone(), mb];
    let fb_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: fb,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(fb_resp.accepted_ids, vec!["s-2dev".to_string()]);
    assert!(fb_resp.skipped_stale_ids.is_empty());
    let fork_sid = fb_resp
        .conflict_forks
        .get("s-2dev")
        .expect("divergent Device B snapshot must be preserved as a conflict fork");
    assert!(fork_sid.starts_with("s-2dev~fork-"));
    let msgs_2dev = get_session_msgs(&url, &token, "s-2dev").await;
    assert_eq!(msgs_2dev.len(), 3);
    assert_eq!(msgs_2dev[2].content, "device_a_turn");
    let msgs_fork = get_session_msgs(&url, &token, fork_sid).await;
    assert_eq!(msgs_fork.len(), 3);
    assert_eq!(msgs_fork[2].content, "device_b_turn");

    let m3 = mk_msg(3, t0 + 3_000, "old_3");
    let m4 = mk_msg(4, t0 + 4_000, "old_4");
    let mut rw = make_sess(
        "s-tomb",
        "gemini",
        repo,
        t0 + 5_000,
        "Tomb",
        None,
        None,
        None,
        vec![],
    );
    rw.started_at = t0;
    rw.messages = vec![m1.clone(), m2.clone(), m3.clone(), m4.clone()];
    let c4 = chain_to_hex(advance_message_chain([0u8; 32], &rw.messages));
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: rw.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;

    let mut stepback_rw = rw.clone();
    stepback_rw.updated_at = Some(t0 + 1_000);
    stepback_rw.messages = vec![m1.clone(), m2.clone()];
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: stepback_rw,
                delta: None,
                replace_base: Some(IngestReplaceBase {
                    prev_message_count: 4,
                    prev_event_count: 0,
                    prev_msg_chain: c4,
                    prev_ev_chain: e0.clone(),
                    prev_revision: None,
                }),
            }]
        )
        .await
        .accepted_ids,
        vec!["s-tomb".to_string()]
    );

    let mut delayed_old = rw.clone();
    delayed_old.updated_at = Some(t0 + 4_000);
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: delayed_old.clone(),
                delta: None,
                replace_base: None,
            }]
        )
        .await
        .skipped_stale_ids,
        vec!["s-tomb".to_string()]
    );
    delayed_old.updated_at = Some(t0 + 20_000);
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: delayed_old.clone(),
                delta: None,
                replace_base: None,
            }]
        )
        .await
        .skipped_stale_ids,
        vec!["s-tomb".to_string()]
    );
    delayed_old.updated_at = Some(t0 + 25_000);
    ingest(&url, &token, repo, vec![delayed_old]).await;
    assert_eq!(get_session_msgs(&url, &token, "s-tomb").await.len(), 2);

    let m3_new = mk_msg(3, t0 + 6_000, "post_rewind_3");
    let mut fresh = rw;
    fresh.updated_at = Some(t0 + 2_000);
    fresh.messages = vec![m1, m2, m3_new];
    assert_eq!(
        send_v2(
            &url,
            &token,
            repo,
            vec![IngestV2SessionEntry {
                session: fresh,
                delta: None,
                replace_base: None,
            }]
        )
        .await
        .accepted_ids,
        vec!["s-tomb".to_string()]
    );
    let final_msgs = get_session_msgs(&url, &token, "s-tomb").await;
    assert_eq!(final_msgs.len(), 3);
    assert_eq!(final_msgs[2].content, "post_rewind_3");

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
    let failed_job: i64 = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "INSERT INTO webhook_lineage_jobs (
                tenant_id, project_id, scope_json, linked_done, status, attempts,
                next_run_at_ms, lease_until_ms, created_at_ms, updated_at_ms
             ) VALUES ($1, $2, '{}', TRUE, 'failed', 8, 1, NULL, 1, 1)
             RETURNING id",
            &[&tid, &pid],
        )
        .await
        .unwrap()
        .get(0);
    let _ = advance_event_chain([0u8; 32], &[]);
    assert!(
        !drain_jobs_within_budget(&state, &[failed_job], Duration::from_millis(500)).await,
        "failed job must never report all_done=true"
    );
}
