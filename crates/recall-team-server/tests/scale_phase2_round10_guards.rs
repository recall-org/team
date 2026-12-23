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

async fn setup_r10(
    prefix: &str,
) -> Option<(
    String,
    String,
    String,
    DbPool,
    Arc<LocalEnvelopeKms>,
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
    let app = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    create_group(&url, &owner.admin_token, "github.com/acme").await;
    Some((
        db_url,
        schema,
        url,
        pool,
        kms,
        owner.admin_token,
        owner.tenant_id,
    ))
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
async fn round10_stale_header_chunks_null_meta_excerpt_and_future_sec_migration() {
    let Some((db_url, schema, url, pool, _kms, token, _tid)) = setup_r10("p2r10a").await else {
        return;
    };
    let repo = "github.com/acme/round10-core";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let e0 = chain_to_hex([0u8; 32]);
    let m1 = mk_msg(1, t0, "user prompt one");
    let m2 = mk_msg(2, t0 + 1_000, "assistant reply two");
    let m3 = mk_msg(2, t0 + 2_000, "branch three");
    let c1 = advance_message_chain([0u8; 32], std::slice::from_ref(&m1));
    let c2 = advance_message_chain(c1, std::slice::from_ref(&m2));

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

    let mut s_f9 = make_sess(
        "s-r10-f9",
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
    let old_hdr: Vec<u8> = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT encrypted_header FROM sessions WHERE project_id = $1 AND session_id = 's-r10-f9'",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0);
    let mut f9_d2 = s_f9.clone();
    f9_d2.updated_at = Some(t0 + 2_000);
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
    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE sessions SET encrypted_header = $2 WHERE project_id = $1 AND session_id = 's-r10-f9'",
            &[&pid, &old_hdr],
        )
        .await
        .unwrap();
    let mut f9_m1_m3 = s_f9.clone();
    f9_m1_m3.updated_at = Some(t0 + 5_000);
    f9_m1_m3.messages = vec![m1.clone(), m3];
    let f9_resp = send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: f9_m1_m3,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let f9_fork = f9_resp.conflict_forks.get("s-r10-f9").cloned().unwrap();
    assert_eq!(
        get_hit(&url, &token, &f9_fork).await.messages[1].content,
        "branch three"
    );
    let chunk_cnt: i64 = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT COUNT(*) FROM session_blob_chunks WHERE project_id = $1 AND session_id = 's-r10-f9'",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(chunk_cnt, 1);

    let mut s_null = make_sess(
        "s-r10-null",
        "codex",
        repo,
        t0,
        "Old",
        Some("Temp Summary"),
        Some("feat/old"),
        Some("aaaa1111"),
        vec![],
    );
    s_null.started_at = t0;
    s_null.messages = vec![m1.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_null.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut clear_d2 = s_null.clone();
    clear_d2.title = "Cleared".into();
    clear_d2.summary = None;
    clear_d2.git_branch = None;
    clear_d2.head_commit = None;
    clear_d2.updated_at = Some(t0 + 9_000);
    clear_d2.messages = vec![m2.clone()];
    send_v2(
        &url,
        &token,
        repo,
        vec![IngestV2SessionEntry {
            session: clear_d2,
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
    let after_delta = get_hit(&url, &token, "s-r10-null").await;
    assert_eq!(after_delta.excerpt.as_deref(), Some("user prompt one"));

    let mut older_full = s_null;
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
    let null_row = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT git_branch, head_commit FROM sessions WHERE project_id = $1 AND session_id = 's-r10-null'",
            &[&pid],
        )
        .await
        .unwrap();
    assert_eq!(null_row.get::<_, Option<String>>(0), None);
    assert_eq!(null_row.get::<_, Option<String>>(1), None);

    let before_mig_ms = now_ms();
    let future_sec = (before_mig_ms / 1000) + 86_400 * 365;
    let db = pool.get().await.unwrap();
    db.execute(
        "UPDATE sessions SET started_at = $2, updated_at = $2 WHERE project_id = $1 AND session_id = 's-r10-null'",
        &[&pid, &future_sec],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE session_search_meta SET sort_ts_ms = $2 WHERE project_id = $1 AND session_id = 's-r10-null'",
        &[&pid, &future_sec],
    )
    .await
    .unwrap();
    db.execute("DELETE FROM schema_migrations WHERE version = 1", &[])
        .await
        .unwrap();
    let _reconnected = DbPool::connect(&db_url, Some(&schema), 4).await.unwrap();
    let after_mig_ms = now_ms();
    let fixed_row = db
        .query_one(
            "SELECT started_at, updated_at FROM sessions WHERE project_id = $1 AND session_id = 's-r10-null'",
            &[&pid],
        )
        .await
        .unwrap();
    let fixed_start: i64 = fixed_row.get(0);
    let fixed_updated: Option<i64> = fixed_row.get(1);
    let fixed_meta: i64 = db
        .query_one(
            "SELECT sort_ts_ms FROM session_search_meta WHERE project_id = $1 AND session_id = 's-r10-null'",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0);
    let fixed_shard: i64 = db
        .query_one(
            "SELECT max_sort_ts_ms FROM project_session_stats_shards
             WHERE project_id = $1 AND shard = (abs(hashtext('s-r10-null')::BIGINT) % 64)::SMALLINT",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0);
    assert!(fixed_start >= before_mig_ms - 5_000 && fixed_start <= after_mig_ms + 5_000);
    assert_eq!(fixed_updated, Some(fixed_start));
    assert_eq!(fixed_meta, fixed_start);
    assert!(fixed_shard >= before_mig_ms - 5_000 && fixed_shard <= after_mig_ms + 5_000);
    assert!(fixed_shard >= fixed_start);
}

#[tokio::test]
async fn round10_unlinked_merged_guards_retract_kms_fail_closed_and_daily_cap_per_row() {
    let Some((_db_url, _schema, url, pool, kms, owner_token, tid)) = setup_r10("p2r10b").await
    else {
        return;
    };
    let repo = "github.com/acme/round10-merged";
    enable_repo(&url, &owner_token, repo).await;
    let (dev_uid, dev_token) = invite_dev(&url, &owner_token, "dev@p2r10b.test").await;
    let t0 = now_ms() - 10 * 86_400_000;

    let m1 = mk_msg(1, t0, "implemented fixes #88 in payment ledger");
    let ev_pr88 = IngestEventPayload {
        seq: 1,
        kind: "pr_url".into(),
        target: Some("https://github.com/acme/round10-merged/pull/88".into()),
        files: vec![],
    };
    let mut s_f16 = make_sess(
        "s-r10-f16",
        "codex",
        repo,
        t0,
        "Unlinked Merged Write",
        None,
        None,
        None,
        vec![ev_pr88.clone()],
    );
    s_f16.started_at = t0;
    s_f16.messages = vec![m1.clone()];
    let c1 = chain_to_hex(advance_message_chain([0u8; 32], std::slice::from_ref(&m1)));
    let ce1 = chain_to_hex(advance_event_chain(
        [0u8; 32],
        std::slice::from_ref(&ev_pr88),
    ));
    send_v2(
        &url,
        &dev_token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_f16.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;

    let mut s_cap = make_sess(
        "s-r10-cap",
        "codex",
        repo,
        now_ms() - 60_000,
        "Cap Test",
        None,
        None,
        None,
        vec![],
    );
    s_cap.messages = vec![mk_msg(1, now_ms() - 60_000, "base cap")];
    send_v2(
        &url,
        &dev_token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_cap.clone(),
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let mut s_cap_b = s_cap.clone();
    s_cap_b.messages = vec![mk_msg(1, now_ms() - 50_000, "fork cap")];
    let cap_fork_resp = send_v2(
        &url,
        &dev_token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_cap_b,
            delta: None,
            replace_base: None,
        }],
    )
    .await;
    let cap_fork = cap_fork_resp
        .conflict_forks
        .get("s-r10-cap")
        .cloned()
        .unwrap();

    let mut s_kms = make_sess(
        "s-r10-kms",
        "codex",
        repo,
        t0,
        "KMS Revoked Retract",
        None,
        None,
        None,
        vec![],
    );
    s_kms.started_at = t0;
    s_kms.messages = vec![mk_msg(1, t0, "unlinked session under pending job")];
    send_v2(
        &url,
        &dev_token,
        repo,
        vec![IngestV2SessionEntry {
            session: s_kms,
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
        "UPDATE sessions SET is_merged_pr = TRUE WHERE project_id = $1 AND session_id IN ('s-r10-cap', $2)",
        &[&pid, &cap_fork],
    )
    .await
    .unwrap();
    let day_bucket = now_ms() / 86_400_000;
    db.execute(
        "INSERT INTO retract_daily_counts (user_id, day_bucket, count) VALUES ($1, $2, 9)
         ON CONFLICT (user_id, day_bucket) DO UPDATE SET count = 9",
        &[&dev_uid, &day_bucket],
    )
    .await
    .unwrap();
    let (st_cap, cap_txt) = post_json(
        format!("{url}/v1/query"),
        Some(dev_token.clone()),
        TeamQueryRequest::RetractSession {
            session_id: "s-r10-cap".into(),
        },
    )
    .await;
    assert_eq!(st_cap, 200, "cap retract failed: {cap_txt}");
    let rem_cap_rows: Vec<(String, String)> = db
        .query(
            "SELECT session_id, retract_state FROM sessions WHERE project_id = $1 AND session_id IN ('s-r10-cap', $2)",
            &[&pid, &cap_fork],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert_eq!(rem_cap_rows.len(), 1);
    assert_eq!(rem_cap_rows[0].1, "pending_maintainer_delete");
    let final_cnt: i32 = db
        .query_one(
            "SELECT count FROM retract_daily_counts WHERE user_id = $1 AND day_bucket = $2",
            &[&dev_uid, &day_bucket],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(final_cnt, 10);

    db.execute(
        "INSERT INTO project_pull_requests (
            project_id, pr_number, title, state, head_branch, base_branch, head_sha,
            is_default_branch, touched_files, html_url, opened_at_ms, updated_at_ms, merged_at_ms
         ) VALUES ($1, 88, 'PR 88', 'merged', 'feat/pr88', 'main', '8888999900001111', TRUE, $2, 'https://github.com/acme/round10-merged/pull/88', $3, $3, $3)",
        &[&pid, &Vec::<String>::new(), &t0],
    )
    .await
    .unwrap();
    let deferred_run_at = now_ms() + 3_600_000;
    let valid_scope = r#"{"affected_pr_numbers":[88],"branches":[],"base_branch":"main","commit_shas":[],"window_start_ms":null,"window_end_ms":null,"observation_urls":[]}"#;
    db.execute(
        "INSERT INTO webhook_lineage_jobs (
            tenant_id, project_id, scope_json, linked_done, status, attempts,
            next_run_at_ms, lease_until_ms, created_at_ms, updated_at_ms
         ) VALUES ($1, $2, $3, FALSE, 'pending', 0, $4, NULL, $5, $5)",
        &[&tid, &pid, &valid_scope, &deferred_run_at, &t0],
    )
    .await
    .unwrap();

    let mut cas_overwrite = s_f16;
    cas_overwrite.updated_at = Some(now_ms());
    cas_overwrite.messages = vec![mk_msg(1, now_ms(), "erased history")];
    let f16_resp = send_v2(
        &url,
        &dev_token,
        repo,
        vec![IngestV2SessionEntry {
            session: cas_overwrite,
            delta: None,
            replace_base: Some(IngestReplaceBase {
                prev_message_count: 1,
                prev_event_count: 1,
                prev_msg_chain: c1,
                prev_ev_chain: ce1,
                prev_revision: Some(0),
            }),
        }],
    )
    .await;
    assert_eq!(
        f16_resp.skipped_retracted_ids,
        vec!["s-r10-f16".to_string()]
    );
    assert_eq!(
        get_hit(&url, &owner_token, "s-r10-f16").await.messages[0].content,
        "implemented fixes #88 in payment ledger"
    );

    kms.set_revoked(true);
    db.execute(
        "UPDATE tenants SET kms_revoked = TRUE, key_epoch = key_epoch + 1 WHERE id = $1",
        &[&tid],
    )
    .await
    .unwrap();
    let (st_kms, kms_txt) = post_json(
        format!("{url}/v1/query"),
        Some(dev_token),
        TeamQueryRequest::RetractSession {
            session_id: "s-r10-kms".into(),
        },
    )
    .await;
    assert_eq!(st_kms, 200, "kms-revoked retract failed: {kms_txt}");
    let kms_state: String = db
        .query_one(
            "SELECT retract_state FROM sessions WHERE project_id = $1 AND session_id = 's-r10-kms'",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(kms_state, "pending_maintainer_delete");
}
