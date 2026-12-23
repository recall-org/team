mod scale_support;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db_pool};
use recall_team_server::janitor::run_janitor_sweep_once;
use recall_team_server::state::AppState;
use scale_support::{
    create_group, enable_repo, get_text, ingest, make_sess, post_json, spawn_replica, test_db_url,
};
use team_proto::api::{
    ActivateInviteRequest, ActivateInviteResponse, AuditLogsResponse, DeleteRetractedRequest,
    FlushKeysRequest, InviteUserRequest, InviteUserResponse, RevokeUserRequest, Role,
};
use team_proto::federation::{TeamErrorCode, TeamQueryRequest, TeamQueryResponse};
use uuid::Uuid;

async fn wait_for_cache_len(state: &Arc<AppState>, expected: usize, timeout: Duration) -> usize {
    let deadline = Instant::now() + timeout;
    loop {
        let len = state.dek_cache.lock().unwrap().len();
        if len == expected || Instant::now() >= deadline {
            return len;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn concurrent_cold_start_connect_db_pool_has_zero_ddl_races() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("cold_{}", Uuid::new_v4().simple());
    let mut handles = Vec::new();
    for _ in 0..4 {
        let (url, s) = (db_url.clone(), schema.clone());
        handles.push(tokio::spawn(async move {
            connect_db_pool(&url, Some(&s), DEFAULT_DB_POOL_SIZE).await
        }));
    }
    for handle in handles {
        let pool = handle.await.unwrap().expect("cold-start DDL lock");
        let db = pool.get().await.unwrap();
        assert_eq!(
            db.query_one("SELECT 1", &[])
                .await
                .unwrap()
                .get::<_, i32>(0),
            1
        );
    }
}

#[tokio::test]
async fn two_live_replicas_propagate_flush_keys_and_revoke_via_epoch_and_notify() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("rep_{}", Uuid::new_v4().simple());
    let pool_a = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let pool_b = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = provision_owner_db(&pool_a.get().await.unwrap(), "Acme Rep", "owner@rep.io")
        .await
        .unwrap();
    let kek = generate_random_32();
    let (url_a, _) =
        spawn_replica(pool_a.clone(), Arc::new(LocalEnvelopeKms::new(kek)), true).await;
    let (url_b, state_b) = spawn_replica(pool_b, Arc::new(LocalEnvelopeKms::new(kek)), true).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let repo = "github.com/acme/replica-repo";
    create_group(&url_a, &owner.admin_token, "github.com/acme").await;
    enable_repo(&url_a, &owner.admin_token, repo).await;

    let (st, inv_txt) = post_json(
        format!("{url_a}/v1/admin/invites"),
        Some(owner.admin_token.clone()),
        InviteUserRequest {
            email: "dev@rep.io".into(),
            tenant_role: None,
            group_prefix: Some("github.com/acme".into()),
            group_role: Some(Role::Developer),
            ttl_hours: Some(24),
        },
    )
    .await;
    assert_eq!(st, 200);
    let inv: InviteUserResponse = serde_json::from_str(&inv_txt).unwrap();
    let (st, act_txt) = post_json(
        format!("{url_a}/v1/auth/activate"),
        None,
        ActivateInviteRequest {
            invite_code: inv.invite_code,
        },
    )
    .await;
    assert_eq!(st, 200);
    let dev_token = serde_json::from_str::<ActivateInviteResponse>(&act_txt)
        .unwrap()
        .token;

    ingest(
        &url_a,
        &dev_token,
        repo,
        vec![make_sess(
            "rep-s1",
            "codex",
            repo,
            now_ms(),
            "Rep",
            Some("replica_notify_needle"),
            Some("main"),
            None,
            vec![],
        )],
    )
    .await;

    let search = || TeamQueryRequest::SearchSessions {
        query: "replica_notify_needle".into(),
        source: None,
        repo_remote: None,
        limit: Some(5),
    };
    let (st, q_txt) = post_json(
        format!("{url_b}/v1/query"),
        Some(dev_token.clone()),
        search(),
    )
    .await;
    assert_eq!(st, 200);
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&q_txt).unwrap() else {
        panic!("expected hits on replica B: {q_txt}");
    };
    assert_eq!(hits.len(), 1);
    assert_eq!(state_b.dek_cache.lock().unwrap().len(), 1);

    let (st, _) = post_json(
        format!("{url_a}/v1/admin/flush-keys"),
        Some(owner.admin_token.clone()),
        FlushKeysRequest {
            revoke_kms: false,
            restore_kms: false,
        },
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        wait_for_cache_len(&state_b, 0, Duration::from_secs(3)).await,
        0
    );
    let epoch: i64 = pool_a
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT key_epoch FROM tenants WHERE id = $1",
            &[&owner.tenant_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(epoch >= 1);

    let (st, _) = post_json(
        format!("{url_b}/v1/query"),
        Some(dev_token.clone()),
        search(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(state_b.dek_cache.lock().unwrap().len(), 1);

    let (st, _) = post_json(
        format!("{url_a}/v1/admin/users/revoke"),
        Some(owner.admin_token.clone()),
        RevokeUserRequest {
            email: "dev@rep.io".into(),
        },
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        wait_for_cache_len(&state_b, 0, Duration::from_secs(3)).await,
        0
    );

    let (st, rev_txt) = post_json(format!("{url_b}/v1/query"), Some(dev_token), search()).await;
    assert_eq!(st, 200);
    let TeamQueryResponse::Error { error } = serde_json::from_str(&rev_txt).unwrap() else {
        panic!("expected account_revoked: {rev_txt}");
    };
    assert_eq!(error.code, TeamErrorCode::AccountRevoked);

    let (st, _) = post_json(
        format!("{url_a}/v1/admin/flush-keys"),
        Some(owner.admin_token.clone()),
        FlushKeysRequest {
            revoke_kms: true,
            restore_kms: false,
        },
    )
    .await;
    assert_eq!(st, 200);
    let (st, kms_txt) = post_json(
        format!("{url_b}/v1/query"),
        Some(owner.admin_token),
        search(),
    )
    .await;
    assert_eq!(st, 503, "expected 503 on Replica B: {kms_txt}");
}

#[tokio::test]
async fn sharded_project_session_stats_parity_across_ingest_retract_and_delete() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("shard_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = provision_owner_db(&pool.get().await.unwrap(), "Acme Shard", "owner@shard.io")
        .await
        .unwrap();
    let (base_url, _) = spawn_replica(
        pool.clone(),
        Arc::new(LocalEnvelopeKms::new(generate_random_32())),
        false,
    )
    .await;
    let repo = "github.com/acme/shard-repo";
    create_group(&base_url, &owner.admin_token, "github.com/acme").await;
    enable_repo(&base_url, &owner.admin_token, repo).await;

    let base_ts = now_ms() - 60_000;
    let sessions: Vec<_> = (0..15i64)
        .map(|i| {
            make_sess(
                &format!("shard-s{i:02}"),
                "codex",
                repo,
                base_ts + i * 1_000,
                "Shard",
                Some("body"),
                Some("main"),
                None,
                vec![],
            )
        })
        .collect();
    ingest(&base_url, &owner.admin_token, repo, sessions).await;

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
    let check_parity = |expected: i64| {
        let (pool, pid) = (pool.clone(), pid.clone());
        async move {
            let db = pool.get().await.unwrap();
            let shard_sum: i64 = db
                .query_one(
                    "SELECT COALESCE(SUM(active_count), 0)::BIGINT FROM project_session_stats_shards WHERE project_id = $1",
                    &[&pid],
                )
                .await
                .unwrap()
                .get(0);
            let exact_cnt: i64 = db
                .query_one(
                    "SELECT COUNT(*)::BIGINT FROM sessions WHERE project_id = $1 AND retract_state = 'active'",
                    &[&pid],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(shard_sum, expected);
            assert_eq!(exact_cnt, expected);
        }
    };

    check_parity(15).await;
    ingest(
        &base_url,
        &owner.admin_token,
        repo,
        vec![make_sess(
            "shard-s00",
            "codex",
            repo,
            base_ts,
            "Shard",
            Some("body"),
            Some("main"),
            None,
            vec![],
        )],
    )
    .await;
    check_parity(15).await;

    for sid in ["shard-s01", "shard-s02", "shard-s03"] {
        let (st, _) = post_json(
            format!("{base_url}/v1/query"),
            Some(owner.admin_token.clone()),
            TeamQueryRequest::RetractSession {
                session_id: sid.into(),
            },
        )
        .await;
        assert_eq!(st, 200);
    }
    check_parity(12).await;

    for sid in ["shard-s01", "shard-s02"] {
        let (st, _) = post_json(
            format!("{base_url}/v1/admin/retracted/delete"),
            Some(owner.admin_token.clone()),
            DeleteRetractedRequest {
                session_id: sid.into(),
            },
        )
        .await;
        assert_eq!(st, 204);
    }
    check_parity(12).await;

    pool.get()
        .await
        .unwrap()
        .execute(
            "DELETE FROM sessions WHERE project_id = $1 AND session_id = 'shard-s04'",
            &[&pid],
        )
        .await
        .unwrap();
    check_parity(11).await;

    pool.get()
        .await
        .unwrap()
        .execute("DELETE FROM sessions WHERE project_id = $1", &[&pid])
        .await
        .unwrap();
    check_parity(0).await;
    let stale_ts: Option<i64> = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT MAX(max_sort_ts_ms) FROM project_session_stats_shards WHERE project_id = $1",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stale_ts, None);
}

#[tokio::test]
async fn janitor_sweep_cleans_expired_rows_and_preserves_active_rows() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("jan_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = provision_owner_db(&pool.get().await.unwrap(), "Acme Jan", "owner@jan.io")
        .await
        .unwrap();

    let now = now_ms();
    let day_ms = 86_400_000i64;
    let (old_ms, recent_ms, future_ms, cur_day) = (
        now - 35 * day_ms,
        now - 5 * day_ms,
        now + 5 * day_ms,
        now / day_ms,
    );
    {
        let db = pool.get().await.unwrap();
        db.execute(
            "INSERT INTO web_sessions (session_token_hash, user_id, csrf_token, expires_at_ms, created_at_ms)
             VALUES ('ws_exp', $1, 'c1', $2, $3), ('ws_live', $1, 'c2', $4, $3)",
            &[&owner.user_id, &(now - 1_000), &recent_ms, &future_ms],
        )
        .await
        .unwrap();
        db.execute(
            "INSERT INTO web_login_tickets (ticket_hash, user_id, expires_at_ms, created_at_ms)
             VALUES ('wt_exp', $1, $2, $3), ('wt_live', $1, $4, $3)",
            &[&owner.user_id, &(now - 1_000), &recent_ms, &future_ms],
        )
        .await
        .unwrap();
        db.execute(
            "INSERT INTO webhook_deliveries (scope_key, delivery_id, received_at_ms)
             VALUES ('global', 'wh_old', $1), ('global', 'wh_new', $2)",
            &[&old_ms, &recent_ms],
        )
        .await
        .unwrap();
        db.execute(
            "INSERT INTO invites (code_hash, tenant_id, email, expires_at_ms, consumed_at_ms)
             VALUES ('h1', $1, 'a@j.io', $2, NULL),
                    ('h2', $1, 'b@j.io', $3, $2),
                    ('h3', $1, 'c@j.io', $3, NULL)",
            &[&owner.tenant_id, &old_ms, &future_ms],
        )
        .await
        .unwrap();
        db.execute(
            "INSERT INTO retract_daily_counts (user_id, day_bucket, count)
             VALUES ($1, $2, 2), ($1, $3, 1)",
            &[&owner.user_id, &(cur_day - 31), &(cur_day - 2)],
        )
        .await
        .unwrap();
    }

    let stats = run_janitor_sweep_once(&pool).await.unwrap();
    assert_eq!(
        (
            stats.web_sessions,
            stats.web_tickets,
            stats.webhook_deliveries,
            stats.invites,
            stats.retract_counts
        ),
        (1, 1, 1, 2, 1)
    );
    let db = pool.get().await.unwrap();
    for tbl in [
        "web_sessions",
        "web_login_tickets",
        "webhook_deliveries",
        "invites",
        "retract_daily_counts",
    ] {
        let cnt: i64 = db
            .query_one(&format!("SELECT COUNT(*)::BIGINT FROM {tbl}"), &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(cnt, 1, "expected 1 active row remaining in {tbl}");
    }
}

#[tokio::test]
async fn admin_audit_logs_supports_limit_and_before_id_pagination() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("aud_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = provision_owner_db(&pool.get().await.unwrap(), "Acme Aud", "owner@aud.io")
        .await
        .unwrap();
    let (base_url, _) = spawn_replica(
        pool.clone(),
        Arc::new(LocalEnvelopeKms::new(generate_random_32())),
        false,
    )
    .await;
    let repo = "github.com/acme/audit-repo";
    create_group(&base_url, &owner.admin_token, "github.com/acme").await;
    enable_repo(&base_url, &owner.admin_token, repo).await;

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
    let now = now_ms();
    {
        let db = pool.get().await.unwrap();
        for i in 1..=5i64 {
            db.execute(
                "INSERT INTO read_audit_logs
                 (tenant_id, project_id, session_id, viewer_user_id, viewer_email, viewer_role, surface, viewed_at_ms)
                 VALUES ($1, $2, $3, $4, 'guest@aud.io', 'guest', 'cli_query', $5)",
                &[&owner.tenant_id, &pid, &format!("aud-s{i}"), &owner.user_id, &(now + i)],
            )
            .await
            .unwrap();
        }
    }

    let (st, p1_txt) = get_text(
        format!("{base_url}/v1/admin/audit-logs?limit=2"),
        Some(owner.admin_token.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let p1: AuditLogsResponse = serde_json::from_str(&p1_txt).unwrap();
    assert_eq!(p1.entries.len(), 2);
    assert!(p1.entries[0].id < p1.entries[1].id && p1.entries[1].session_id == "aud-s5");

    let (st, p2_txt) = get_text(
        format!(
            "{base_url}/v1/admin/audit-logs?limit=2&before_id={}",
            p1.entries[0].id
        ),
        Some(owner.admin_token.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let p2: AuditLogsResponse = serde_json::from_str(&p2_txt).unwrap();
    assert_eq!(p2.entries.len(), 2);
    assert!(p2.entries[0].id < p2.entries[1].id && p2.entries[1].id < p1.entries[0].id);

    let (st, p3_txt) = get_text(
        format!(
            "{base_url}/v1/admin/audit-logs?limit=2&before_id={}",
            p2.entries[0].id
        ),
        Some(owner.admin_token),
    )
    .await;
    assert_eq!(st, 200);
    let p3: AuditLogsResponse = serde_json::from_str(&p3_txt).unwrap();
    assert_eq!(p3.entries.len(), 1);
    assert_eq!(p3.entries[0].session_id, "aud-s1");

    let seen: BTreeSet<i64> = p1
        .entries
        .iter()
        .chain(&p2.entries)
        .chain(&p3.entries)
        .map(|e| e.id)
        .collect();
    assert_eq!(seen.len(), 5);
}
