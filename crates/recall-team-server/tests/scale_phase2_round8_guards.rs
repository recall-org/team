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
    ActivateInviteRequest, ActivateInviteResponse, IngestDeltaBase, IngestReplaceBase,
    IngestV2BatchRequest, IngestV2BatchResponse, IngestV2SessionEntry, InviteUserRequest,
    InviteUserResponse, Role, advance_message_chain, chain_to_hex,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;

async fn setup_r8(prefix: &str) -> Option<(String, DbPool, String)> {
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
async fn round8_corrupt_header_high_rev_missing_chunk_heal_and_batch_cas_strip() {
    let Some((url, pool, token)) = setup_r8("p2r8").await else {
        return;
    };
    let repo = "github.com/acme/round8-guards";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let e0 = chain_to_hex([0u8; 32]);
    let m1 = mk_msg(1, t0, "m1");
    let m2_a = mk_msg(2, t0 + 1_000, "branch_a");
    let m2_b = mk_msg(2, t0 + 2_000, "branch_b");
    let m2_c = mk_msg(2, t0 + 3_000, "branch_c");

    let mut s_aba = make_sess(
        "s-r8-aba",
        "codex",
        repo,
        t0,
        "R8ABA",
        None,
        None,
        None,
        vec![],
    );
    s_aba.started_at = t0;
    s_aba.messages = vec![m1.clone(), m2_a.clone()];
    let ca = chain_to_hex(advance_message_chain([0u8; 32], &s_aba.messages));
    let mut s_b = s_aba.clone();
    s_b.updated_at = Some(t0 + 2_000);
    s_b.messages = vec![m1.clone(), m2_b.clone()];
    let cb = chain_to_hex(advance_message_chain([0u8; 32], &s_b.messages));

    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_aba.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_b.clone(),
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
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_aba.clone(),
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
    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE sessions SET encrypted_header = $2 WHERE project_id = $1 AND session_id = 's-r8-aba'",
            &[&pid, &vec![0xbau8, 0xad, 0xf0, 0x0d]],
        )
        .await
        .unwrap();

    let healed = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_aba,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let healed_rev = *healed.session_revisions.get("s-r8-aba").unwrap();
    assert!(healed_rev >= (1u64 << 51));

    let replay_rev1 = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_b,
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 2,
                prev_event_count: 0,
                prev_msg_chain: ca,
                prev_ev_chain: e0.clone(),
                prev_revision: Some(1),
            }),
        }],
    )
    .await;
    assert!(replay_rev1.conflict_forks.contains_key("s-r8-aba"));
    assert_eq!(
        get_session_msgs(&url, &token, "s-r8-aba").await[1].content,
        "branch_a"
    );

    let mut s_heal = make_sess(
        "s-r8-heal",
        "codex",
        repo,
        t0,
        "R8Heal",
        None,
        None,
        None,
        vec![],
    );
    s_heal.started_at = t0;
    s_heal.messages = vec![m1.clone()];
    let c1 = advance_message_chain([0u8; 32], std::slice::from_ref(&m1));
    let c2 = advance_message_chain(c1, std::slice::from_ref(&m2_a));
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_heal.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut d2 = s_heal.clone();
    d2.updated_at = Some(t0 + 5_000);
    d2.messages = vec![m2_a.clone()];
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
    .await;
    pool.get()
        .await
        .unwrap()
        .execute(
            "DELETE FROM session_blob_chunks WHERE project_id = $1 AND session_id = 's-r8-heal'",
            &[&pid],
        )
        .await
        .unwrap();
    let (st_before, _) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::GetSession {
            session_id: "s-r8-heal".into(),
        },
    )
    .await;
    assert_eq!(st_before, 500);

    let mut full_older = s_heal;
    full_older.updated_at = Some(t0);
    full_older.messages = vec![m1.clone(), m2_a.clone()];
    let heal_chunk = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: full_older.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(heal_chunk.accepted_ids, vec!["s-r8-heal".to_string()]);
    assert_eq!(get_session_msgs(&url, &token, "s-r8-heal").await.len(), 2);

    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE sessions SET encrypted_messages = $2 WHERE project_id = $1 AND session_id = 's-r8-heal'",
            &[&pid, &vec![0xdeu8, 0xad, 0xbe, 0xef]],
        )
        .await
        .unwrap();
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: full_older,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(get_session_msgs(&url, &token, "s-r8-heal").await.len(), 2);

    let mut s_dup = make_sess(
        "s-r8-dup",
        "codex",
        repo,
        t0,
        "R8Dup",
        None,
        None,
        None,
        vec![],
    );
    s_dup.started_at = t0;
    s_dup.messages = vec![m1.clone(), m2_a];
    let c_dup = chain_to_hex(advance_message_chain([0u8; 32], &s_dup.messages));
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_dup.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut dup_b = s_dup.clone();
    dup_b.updated_at = Some(t0 + 2_000);
    dup_b.messages = vec![m1.clone(), m2_b];
    let mut dup_c = s_dup;
    dup_c.updated_at = Some(t0 + 3_000);
    dup_c.messages = vec![m1, m2_c];
    let rb_dup = IngestReplaceBase {
        prev_message_count: 2,
        prev_event_count: 0,
        prev_msg_chain: c_dup,
        prev_ev_chain: e0,
        prev_revision: Some(0),
    };
    let dup_res = send_v2(
        &url,
        &token,
        repo,
        vec![
            IngestV2SessionEntry {
                session: dup_b,
                delta: None,
                replace_base: Some(rb_dup.clone()),
            },
            IngestV2SessionEntry {
                session: dup_c,
                delta: None,
                replace_base: Some(rb_dup),
            },
        ],
    )
    .await;
    assert_eq!(dup_res.accepted, 2);
    assert!(dup_res.conflict_forks.contains_key("s-r8-dup"));
    assert_eq!(dup_res.conflict_fork_ids.len(), 2);
    assert_eq!(
        get_session_msgs(&url, &token, "s-r8-dup").await[1].content,
        "branch_a"
    );
    let mut fork_contents: Vec<String> = Vec::new();
    for fid in &dup_res.conflict_fork_ids {
        fork_contents.push(get_session_msgs(&url, &token, fid).await[1].content.clone());
    }
    fork_contents.sort();
    assert_eq!(fork_contents, vec!["branch_b", "branch_c"]);
}

#[tokio::test]
async fn round9_retract_checks_authoritative_merged_pr_before_async_worker_runs() {
    let Some((url, pool, owner_token)) = setup_r8("p2r9ret").await else {
        return;
    };
    let repo = "github.com/acme/round9-retract";
    enable_repo(&url, &owner_token, repo).await;

    let (st_inv, inv_txt) = post_json(
        format!("{url}/v1/admin/invites"),
        Some(owner_token.clone()),
        InviteUserRequest {
            email: "dev@p2r9ret.test".into(),
            tenant_role: None,
            group_prefix: Some("github.com/acme".into()),
            group_role: Some(Role::Developer),
            ttl_hours: Some(24),
        },
    )
    .await;
    assert_eq!(st_inv, 200, "invite failed: {inv_txt}");
    let inv: InviteUserResponse = serde_json::from_str(&inv_txt).unwrap();
    let (st_login, login_txt) = post_json(
        format!("{url}/v1/auth/activate"),
        None,
        ActivateInviteRequest {
            invite_code: inv.invite_code,
        },
    )
    .await;
    assert_eq!(st_login, 200, "activate failed: {login_txt}");
    let dev: ActivateInviteResponse = serde_json::from_str(&login_txt).unwrap();
    let dev_token = dev.token;

    let t0 = now_ms() - 10 * 86_400_000;
    let mut sess = make_sess(
        "s-r9-ret",
        "codex",
        repo,
        t0,
        "Merged Race",
        None,
        Some("feat/race"),
        Some("11112222"),
        vec![],
    );
    sess.started_at = t0;
    sess.messages = vec![mk_msg(1, t0, "implemented feature")];
    send_v2(
        &url,
        &dev_token,
        repo,
        vec![IngestV2SessionEntry {
            session: sess,
            delta: None,
            replace_base: None,
        }],
    )
    .await;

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
        "UPDATE sessions SET ingested_at_ms = $2, is_merged_pr = FALSE
         WHERE project_id = $1 AND session_id = 's-r9-ret'",
        &[&pid, &t0],
    )
    .await
    .unwrap();
    db.execute(
        "INSERT INTO project_pull_requests (
            project_id, pr_number, title, state, head_branch, base_branch, head_sha,
            is_default_branch, touched_files, html_url, opened_at_ms, updated_at_ms, merged_at_ms
         ) VALUES ($1, 77, 'Merged PR', 'merged', 'feat/race', 'main', '11112222', TRUE, $2, 'https://github.com/acme/round9-retract/pull/77', $3, $3, $3)",
        &[&pid, &Vec::<String>::new(), &t0],
    )
    .await
    .unwrap();
    db.execute(
        "INSERT INTO session_lineage_links (
            project_id, session_id, pr_number, confidence_tier, confidence_score,
            matched_signals, matched_files, updated_at_ms
         ) VALUES ($1, 's-r9-ret', 77, 'high', 95, $2, $3, $4)",
        &[
            &pid,
            &vec!["head_sha".to_string()],
            &Vec::<String>::new(),
            &t0,
        ],
    )
    .await
    .unwrap();

    let (st_ret, ret_txt) = post_json(
        format!("{url}/v1/query"),
        Some(dev_token),
        TeamQueryRequest::RetractSession {
            session_id: "s-r9-ret".into(),
        },
    )
    .await;
    assert_eq!(st_ret, 200, "retract failed: {ret_txt}");

    let row = db
        .query_one(
            "SELECT retract_state, author_label FROM sessions WHERE project_id = $1 AND session_id = 's-r9-ret'",
            &[&pid],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "pending_maintainer_delete");
    assert_eq!(row.get::<_, String>(1), "anonymous");
}
