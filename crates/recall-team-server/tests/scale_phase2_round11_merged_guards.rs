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
    ActivateInviteRequest, ActivateInviteResponse, IngestDeltaBase, IngestEventPayload,
    IngestReplaceBase, IngestV2BatchRequest, IngestV2BatchResponse, IngestV2SessionEntry,
    InviteUserRequest, InviteUserResponse, Role, advance_event_chain, advance_message_chain,
    chain_to_hex,
};
use team_proto::federation::{TeamHit, TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;

async fn setup_r11m(prefix: &str) -> Option<(String, DbPool, String)> {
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

async fn invite_dev(url: &str, owner_token: &str, email: &str) -> (String, String) {
    let (st, txt) = post_json(
        format!("{url}/v1/admin/invites"),
        Some(owner_token.into()),
        InviteUserRequest {
            email: email.into(),
            tenant_role: None,
            group_prefix: Some("github.com/acme".into()),
            group_role: Some(Role::Developer),
            ttl_hours: Some(24),
        },
    )
    .await;
    assert_eq!(st, 200, "invite failed: {txt}");
    let inv: InviteUserResponse = serde_json::from_str(&txt).unwrap();
    let (st, atxt) = post_json(
        format!("{url}/v1/auth/activate"),
        None,
        ActivateInviteRequest {
            invite_code: inv.invite_code,
        },
    )
    .await;
    assert_eq!(st, 200, "activate failed: {atxt}");
    let act: ActivateInviteResponse = serde_json::from_str(&atxt).unwrap();
    (act.user_id, act.token)
}

#[tokio::test]
async fn round11_exact_merged_guard_unverified_fail_closed_and_concurrent_first_day_cap() {
    let Some((url, pool, owner_token)) = setup_r11m("p2r11b").await else {
        return;
    };
    let repo_a = "github.com/acme/round11-alpha";
    let repo_b = "github.com/acme/round11-beta";
    enable_repo(&url, &owner_token, repo_a).await;
    enable_repo(&url, &owner_token, repo_b).await;
    let (dev_uid, dev_token) = invite_dev(&url, &owner_token, "dev@p2r11b.test").await;
    let db = pool.get().await.unwrap();
    let pid_a: String = db
        .query_one(
            "SELECT id FROM projects WHERE canonical_remote = $1",
            &[&repo_a],
        )
        .await
        .unwrap()
        .get(0);
    let pid_b: String = db
        .query_one(
            "SELECT id FROM projects WHERE canonical_remote = $1",
            &[&repo_b],
        )
        .await
        .unwrap()
        .get(0);

    let now = now_ms();
    let thirty_days_ago = now - 30 * 86_400_000;
    let squash_sha = "9999888877776666555544443333222211110000";
    db.execute(
        "INSERT INTO project_pull_requests (
            project_id, pr_number, title, state, head_branch, base_branch, head_sha,
            merge_commit_sha, is_default_branch, touched_files, html_url,
            opened_at_ms, updated_at_ms, merged_at_ms
         ) VALUES ($1, 42, 'Old Payments PR', 'merged', 'feat/payments', 'main',
            '1111222233334444555566667777888899990000', $2, TRUE, $3,
            'https://github.com/acme/round11-alpha/pull/42', $4, $4, $4)",
        &[&pid_a, &squash_sha, &Vec::<String>::new(), &thirty_days_ago],
    )
    .await
    .unwrap();

    let e0 = chain_to_hex([0u8; 32]);
    let m1 = mk_msg(1, "user", now - 5_000, "new work on reused branch");
    let m2 = mk_msg(2, "assistant", now - 2_000, "second turn must persist");
    let c1 = advance_message_chain([0u8; 32], std::slice::from_ref(&m1));
    let c2 = advance_message_chain(c1, std::slice::from_ref(&m2));

    let reused_sid = "s-r11-reused-branch";
    let mut s_reused = make_sess(
        reused_sid,
        "codex",
        repo_a,
        now - 5_000,
        "Reused Branch",
        None,
        Some("feat/payments"),
        None,
        vec![],
    );
    s_reused.started_at = now - 5_000;
    s_reused.messages = vec![m1.clone()];
    send_v2(
        &url,
        &dev_token,
        repo_a,
        vec![IngestV2SessionEntry {
            session: s_reused.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut s_reused_d2 = s_reused;
    s_reused_d2.updated_at = Some(now - 2_000);
    s_reused_d2.messages = vec![m2.clone()];
    let reused_resp = send_v2(
        &url,
        &dev_token,
        repo_a,
        vec![IngestV2SessionEntry {
            session: s_reused_d2,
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
    assert_eq!(reused_resp.accepted_ids, vec![reused_sid.to_string()]);
    assert!(reused_resp.skipped_retracted_ids.is_empty());
    assert_eq!(
        get_hit(&url, &dev_token, reused_sid).await.messages.len(),
        2
    );

    let bystander_sid = "s-r11-bystander-main";
    let mut s_bystander = make_sess(
        bystander_sid,
        "codex",
        repo_a,
        now - 5_000,
        "Bystander Main",
        None,
        Some("main"),
        Some(squash_sha),
        vec![],
    );
    s_bystander.started_at = now - 5_000;
    s_bystander.messages = vec![m1.clone()];
    send_v2(
        &url,
        &dev_token,
        repo_a,
        vec![IngestV2SessionEntry {
            session: s_bystander.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut s_bystander_d2 = s_bystander;
    s_bystander_d2.updated_at = Some(now - 2_000);
    s_bystander_d2.messages = vec![m2];
    let bystander_resp = send_v2(
        &url,
        &dev_token,
        repo_a,
        vec![IngestV2SessionEntry {
            session: s_bystander_d2,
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
    assert_eq!(bystander_resp.accepted_ids, vec![bystander_sid.to_string()]);
    assert_eq!(
        get_hit(&url, &dev_token, bystander_sid)
            .await
            .messages
            .len(),
        2
    );

    let ev_pr42 = IngestEventPayload {
        seq: 1,
        kind: "pr_url".into(),
        target: Some("https://github.com/acme/round11-alpha/pull/42".into()),
        files: vec![],
    };
    let ce1 = chain_to_hex(advance_event_chain(
        [0u8; 32],
        std::slice::from_ref(&ev_pr42),
    ));
    let mut s_trunc = make_sess(
        "s-r11-truncated-pr42",
        "codex",
        repo_a,
        thirty_days_ago,
        "Truncated Candidate",
        None,
        None,
        None,
        vec![ev_pr42],
    );
    s_trunc.started_at = thirty_days_ago;
    s_trunc.messages = vec![m1.clone()];
    send_v2(
        &url,
        &dev_token,
        repo_a,
        vec![IngestV2SessionEntry {
            session: s_trunc.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    db.execute(
        "DELETE FROM session_lineage_links WHERE project_id = $1 AND session_id = 's-r11-truncated-pr42'",
        &[&pid_a],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE sessions SET is_merged_pr = FALSE, ingested_at_ms = $2
         WHERE project_id = $1 AND session_id = 's-r11-truncated-pr42'",
        &[&pid_a, &thirty_days_ago],
    )
    .await
    .unwrap();
    let mut s_trunc_erase = s_trunc;
    s_trunc_erase.updated_at = Some(now);
    s_trunc_erase.messages = vec![mk_msg(1, "user", now, "attempt erase")];
    let trunc_resp = send_v2(
        &url,
        &dev_token,
        repo_a,
        vec![IngestV2SessionEntry {
            session: s_trunc_erase,
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 1,
                prev_event_count: 1,
                prev_msg_chain: chain_to_hex(c1),
                prev_ev_chain: ce1,
                prev_revision: Some(0),
            }),
        }],
    )
    .await;
    assert_eq!(
        trunc_resp.skipped_retracted_ids,
        vec!["s-r11-truncated-pr42".to_string()]
    );
    let (st_ret, _) = post_json(
        format!("{url}/v1/query"),
        Some(dev_token.clone()),
        TeamQueryRequest::RetractSession {
            session_id: "s-r11-truncated-pr42".into(),
        },
    )
    .await;
    assert_eq!(st_ret, 200);
    let trunc_state: String = db
        .query_one(
            "SELECT retract_state FROM sessions WHERE project_id = $1 AND session_id = 's-r11-truncated-pr42'",
            &[&pid_a],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(trunc_state, "pending_maintainer_delete");

    let mut s_corrupt = make_sess(
        "s-r11-corrupt-ev",
        "codex",
        repo_a,
        now - 5_000,
        "Corrupt Ev",
        None,
        None,
        None,
        vec![],
    );
    s_corrupt.started_at = now - 5_000;
    s_corrupt.messages = vec![m1];
    send_v2(
        &url,
        &dev_token,
        repo_a,
        vec![IngestV2SessionEntry {
            session: s_corrupt.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    db.execute(
        "UPDATE sessions SET encrypted_events = $2
         WHERE project_id = $1 AND session_id = 's-r11-corrupt-ev'",
        &[&pid_a, &vec![0xdeu8, 0xad, 0xbe, 0xef]],
    )
    .await
    .unwrap();
    let mut s_corrupt_ow = s_corrupt;
    s_corrupt_ow.updated_at = Some(now);
    s_corrupt_ow.messages = vec![mk_msg(1, "user", now, "overwrite attempt on unverified")];
    let cor_resp = send_v2(
        &url,
        &dev_token,
        repo_a,
        vec![IngestV2SessionEntry {
            session: s_corrupt_ow,
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 1,
                prev_event_count: 0,
                prev_msg_chain: chain_to_hex(c1),
                prev_ev_chain: e0,
                prev_revision: Some(0),
            }),
        }],
    )
    .await;
    assert!(cor_resp.conflict_forks.contains_key("s-r11-corrupt-ev"));
    let (st_cret, _) = post_json(
        format!("{url}/v1/query"),
        Some(dev_token.clone()),
        TeamQueryRequest::RetractSession {
            session_id: "s-r11-corrupt-ev".into(),
        },
    )
    .await;
    assert_eq!(st_cret, 200);
    let cor_state: String = db
        .query_one(
            "SELECT retract_state FROM sessions WHERE project_id = $1 AND session_id = 's-r11-corrupt-ev'",
            &[&pid_a],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(cor_state, "pending_maintainer_delete");

    for (repo, pid, base_id) in [
        (repo_a, pid_a.as_str(), "s-r11-cap-a"),
        (repo_b, pid_b.as_str(), "s-r11-cap-b"),
    ] {
        let mut base = make_sess(
            base_id,
            "codex",
            repo,
            now - 60_000,
            base_id,
            None,
            None,
            None,
            vec![],
        );
        base.messages = vec![mk_msg(1, "user", now - 60_000, "primary")];
        send_v2(
            &url,
            &dev_token,
            repo,
            vec![IngestV2SessionEntry {
                session: base.clone(),
                delta: None,
                replace_base: None,
            }],
        )
        .await;
        for idx in 1..6 {
            let mut diverged = base.clone();
            diverged.messages = vec![mk_msg(
                1,
                "user",
                now - 50_000 + idx,
                &format!("fork-{idx}"),
            )];
            send_v2(
                &url,
                &dev_token,
                repo,
                vec![IngestV2SessionEntry {
                    session: diverged,
                    delta: None,
                    replace_base: None,
                }],
            )
            .await;
        }
        db.execute(
            "UPDATE sessions SET is_merged_pr = TRUE WHERE project_id = $1 AND (session_id = $2 OR session_id LIKE $3)",
            &[&pid, &base_id, &format!("{base_id}~fork-%")],
        )
        .await
        .unwrap();
    }
    db.execute(
        "DELETE FROM retract_daily_counts WHERE user_id = $1",
        &[&dev_uid],
    )
    .await
    .unwrap();

    let (r_a, r_b) = tokio::join!(
        post_json(
            format!("{url}/v1/query"),
            Some(dev_token.clone()),
            TeamQueryRequest::RetractSession {
                session_id: "s-r11-cap-a".into(),
            },
        ),
        post_json(
            format!("{url}/v1/query"),
            Some(dev_token.clone()),
            TeamQueryRequest::RetractSession {
                session_id: "s-r11-cap-b".into(),
            },
        ),
    );
    assert_eq!(r_a.0, 200);
    assert_eq!(r_b.0, 200);
    let remaining_pending: i64 = db
        .query_one(
            "SELECT COUNT(*) FROM sessions
             WHERE project_id IN ($1, $2)
               AND (session_id LIKE 's-r11-cap-a%' OR session_id LIKE 's-r11-cap-b%')
               AND retract_state = 'pending_maintainer_delete'",
            &[&pid_a, &pid_b],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(remaining_pending, 2);
    let cap_count: i32 = db
        .query_one(
            "SELECT count FROM retract_daily_counts WHERE user_id = $1",
            &[&dev_uid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(cap_count, 10);
}

#[path = "scale_phase2_round11_merged_guards/withdrawal.rs"]
mod withdrawal;
