mod scale_support;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use hmac::{Hmac, Mac};
use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::DbPool;
use recall_team_server::state::ApiError;
use scale_support::{
    create_group, enable_repo, ingest, make_sess, post_json, seed_pr_and_commit, spawn_replica,
    test_db_url,
};
use serde_json::json;
use sha2::Sha256;
use team_proto::api::{ApiErrorBody, IngestBatchRequest};
use team_proto::federation::TeamQueryRequest;

async fn setup_server(prefix: &str) -> Option<(String, DbPool, String, String)> {
    let db_url = test_db_url()?;
    let schema = format!(
        "t_{prefix}_{}",
        uuid::Uuid::new_v4().simple().to_string().get(..10).unwrap()
    );
    let pool = DbPool::connect(&db_url, Some(&schema), 32).await.unwrap();
    let owner = provision_owner_db(&pool.get().await.unwrap(), "AuditOrg", "owner@audit.test")
        .await
        .unwrap();
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let (url, _state) = spawn_replica(pool.clone(), kms, false).await;
    create_group(&url, &owner.admin_token, "github.com/acme").await;
    Some((url, pool, owner.admin_token, owner.tenant_id))
}

#[tokio::test]
async fn concurrent_reverse_shard_ingest_has_zero_deadlocks_and_exact_stats() {
    let Some((url, pool, token, _tenant_id)) = setup_server("deadlock").await else {
        return;
    };
    let repo = "github.com/acme/deadlock-repo";
    enable_repo(&url, &token, repo).await;
    let now = now_ms();

    let mut handles = Vec::new();
    for worker in 0..16usize {
        let u = url.clone();
        let t = token.clone();
        handles.push(tokio::spawn(async move {
            let mut batch = Vec::with_capacity(25);
            for i in 0..25usize {
                let idx = if worker % 2 == 0 { i } else { 24 - i };
                let sid = format!("w{worker:02}-s{idx:02}-{}", uuid::Uuid::new_v4().simple());
                batch.push(make_sess(
                    &sid,
                    "codex",
                    repo,
                    now + (worker * 100 + idx) as i64,
                    &format!("Concurrent {worker}-{idx}"),
                    Some(&format!("token_w{worker}_{idx}")),
                    Some("feat/concurrent"),
                    None,
                    Vec::new(),
                ));
            }
            let (st, txt) = post_json(
                format!("{u}/v1/sessions/ingest"),
                Some(t),
                IngestBatchRequest {
                    repo_remote: repo.into(),
                    sessions: batch,
                },
            )
            .await;
            assert_eq!(st, 200, "worker {worker} failed: {txt}");
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let db = pool.get().await.unwrap();
    let sess_count: i64 = db
        .query_one("SELECT COUNT(*) FROM sessions", &[])
        .await
        .unwrap()
        .get(0);
    let shard_sum: i64 = db
        .query_one(
            "SELECT COALESCE(SUM(active_count), 0)::BIGINT FROM project_session_stats_shards",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(sess_count, 400);
    assert_eq!(shard_sum, 400);
}

#[tokio::test]
async fn timestamp_pings_leave_gin_row_untouched_and_query_uses_gin_index() {
    let Some((url, pool, token, _tenant_id)) = setup_server("hotgin").await else {
        return;
    };
    let repo = "github.com/acme/hotgin-repo";
    enable_repo(&url, &token, repo).await;
    let now = now_ms() - 50 * 15_000;

    let body = (0..300)
        .map(|i| format!("tok_invariant_{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    ingest(
        &url,
        &token,
        repo,
        vec![make_sess(
            "ping-sess",
            "codex",
            repo,
            now,
            "Active Ping",
            Some(&body),
            None,
            None,
            Vec::new(),
        )],
    )
    .await;

    let initial_xmin: String = {
        let db = pool.get().await.unwrap();
        db.query_one(
            "SELECT xmin::text FROM session_search_index WHERE session_id = 'ping-sess'",
            &[],
        )
        .await
        .unwrap()
        .get(0)
    };

    for step in 1..=50i64 {
        ingest(
            &url,
            &token,
            repo,
            vec![make_sess(
                "ping-sess",
                "codex",
                repo,
                now + step * 15_000,
                "Active Ping",
                Some(&body),
                None,
                None,
                Vec::new(),
            )],
        )
        .await;
    }

    let db = pool.get().await.unwrap();
    let final_xmin: String = db
        .query_one(
            "SELECT xmin::text FROM session_search_index WHERE session_id = 'ping-sess'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let final_sort_ts: i64 = db
        .query_one(
            "SELECT sort_ts_ms FROM session_search_meta WHERE session_id = 'ping-sess'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        final_xmin, initial_xmin,
        "session_search_index row must not be rewritten on timestamp-only pings"
    );
    assert_eq!(final_sort_ts, now + 50 * 15_000);

    let pid: String = db
        .query_one(
            "SELECT id FROM projects WHERE canonical_remote = $1",
            &[&repo],
        )
        .await
        .unwrap()
        .get(0);
    let mut pad_batch = Vec::with_capacity(25);
    for i in 0..200i64 {
        pad_batch.push(make_sess(
            &format!("gin-pad-{i:03}"),
            "codex",
            repo,
            now - i * 1_000,
            "Pad",
            Some(&format!("pad_token_{i}")),
            None,
            None,
            Vec::new(),
        ));
        if pad_batch.len() == 25 {
            ingest(&url, &token, repo, std::mem::take(&mut pad_batch)).await;
        }
    }
    db.batch_execute("ANALYZE session_search_index; ANALYZE session_search_meta;")
        .await
        .unwrap();

    let mut conn = pool.get().await.unwrap();
    let tx = conn.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL enable_seqscan = off;")
        .await
        .unwrap();
    let plan: String = tx
        .query(
            "EXPLAIN SELECT m.project_id, m.session_id, m.sort_ts_ms
             FROM session_search_index si
             JOIN session_search_meta m
               ON m.project_id = si.project_id AND m.session_id = si.session_id
             WHERE si.project_id = $1
               AND si.blind_hashes @> ARRAY[12345::BIGINT]
             ORDER BY m.sort_ts_ms DESC, m.session_id ASC
             LIMIT 100",
            &[&pid],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>()
        .join("\n");
    tx.rollback().await.unwrap();
    assert!(
        plan.contains("idx_session_search_blind_gin"),
        "expected GIN index in joined plan:\n{plan}"
    );
}

#[tokio::test]
async fn webhook_lineage_nonblocking_and_bounded_with_merged_intervals() {
    let Some((url, pool, token, tenant_id)) = setup_server("webhook").await else {
        return;
    };
    let repo = "github.com/acme/lineage-bound";
    enable_repo(&url, &token, repo).await;
    let now = now_ms();
    let day = 86_400_000i64;

    let (st, txt) = post_json(
        format!("{url}/v1/admin/tenant/forge"),
        Some(token.clone()),
        json!({ "webhook_secret": "whsec_bound_test" }),
    )
    .await;
    assert_eq!(st, 200, "set webhook secret failed: {txt}");

    let pid: String = {
        let db = pool.get().await.unwrap();
        db.query_one(
            "SELECT id FROM projects WHERE canonical_remote = $1",
            &[&repo],
        )
        .await
        .unwrap()
        .get(0)
    };
    {
        let db = pool.get().await.unwrap();
        seed_pr_and_commit(
            &db,
            &pid,
            10,
            "feat/old-200d",
            "1111111111111111111111111111111111111111",
            &["src/old.rs".into()],
            now - 205 * day,
            now - 200 * day,
        )
        .await;
    }

    let mut batch = Vec::new();
    for i in 0..600i64 {
        batch.push(make_sess(
            &format!("bg-{i:04}"),
            "codex",
            repo,
            now - (i % 10) * day - i,
            "Window Noise",
            Some("noise"),
            Some("main"),
            None,
            Vec::new(),
        ));
        if batch.len() == 25 {
            ingest(&url, &token, repo, std::mem::take(&mut batch)).await;
        }
    }
    if !batch.is_empty() {
        ingest(&url, &token, repo, batch).await;
    }

    ingest(
        &url,
        &token,
        repo,
        vec![
            make_sess(
                "stale-400d",
                "codex",
                repo,
                now - 400 * day,
                "Old Stale",
                Some("old stale branch"),
                Some("feat/abandoned-old"),
                None,
                Vec::new(),
            ),
            make_sess(
                "target-pr-77",
                "codex",
                repo,
                now - 60_000,
                "PR 77 Feature",
                Some("implement pr 77"),
                Some("feat/pr-77"),
                Some("7777777abcdef1234567890abcdef1234567890a"),
                Vec::new(),
            ),
        ],
    )
    .await;

    let wh_body = serde_json::to_vec(&json!({
        "action": "closed",
        "repository": { "html_url": "https://github.com/acme/lineage-bound", "default_branch": "main" },
        "pull_request": {
            "number": 77,
            "title": "PR 77",
            "state": "closed",
            "merged": true,
            "html_url": "https://github.com/acme/lineage-bound/pull/77",
            "created_at": "2026-12-14T00:00:00Z",
            "updated_at": "2026-12-15T00:00:00Z",
            "merged_at": "2026-12-15T00:00:00Z",
            "merge_commit_sha": "8888888abcdef1234567890abcdef1234567890a",
            "head": { "ref": "feat/pr-77", "sha": "7777777abcdef1234567890abcdef1234567890a" },
            "base": { "ref": "main", "sha": "0000000abcdef1234567890abcdef1234567890a" }
        }
    }))
    .unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(b"whsec_bound_test").unwrap();
    mac.update(&wh_body);
    let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));

    let wh_url = format!("{url}/v1/webhooks/github/{tenant_id}");
    let wh_task = tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut resp = agent
            .post(&wh_url)
            .header("Content-Type", "application/json")
            .header("X-GitHub-Event", "pull_request")
            .header("X-GitHub-Delivery", "deliv-bound-77")
            .header("X-Hub-Signature-256", &sig)
            .send(&wh_body[..])
            .unwrap();
        (
            resp.status().as_u16(),
            resp.body_mut().read_to_string().unwrap(),
        )
    });

    let live_ingest = ingest(
        &url,
        &token,
        repo,
        vec![make_sess(
            "bg-0001",
            "codex",
            repo,
            now + 10_000,
            "Concurrent Live Update",
            Some("noise updated"),
            Some("main"),
            None,
            Vec::new(),
        )],
    );
    let (wh_res, ()) = tokio::join!(wh_task, live_ingest);
    let (wh_st, wh_txt) = wh_res.unwrap();
    assert_eq!(wh_st, 200, "webhook failed: {wh_txt}");

    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let pending: i64 = {
            let db = pool.get().await.unwrap();
            db.query_one("SELECT COUNT(*) FROM webhook_lineage_jobs", &[])
                .await
                .unwrap()
                .get(0)
        };
        if pending == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "webhook_lineage_jobs did not drain in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let db = pool.get().await.unwrap();
    let badge: Option<String> = db
        .query_one(
            "SELECT outcome_badge FROM sessions WHERE session_id = 'target-pr-77'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(badge.as_deref(), Some("Merged in PR #77"));
}

#[tokio::test]
async fn replica_boot_skips_ddl_under_live_row_lock_and_maps_sqlstate_to_503() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!(
        "t_bootlock_{}",
        uuid::Uuid::new_v4().simple().to_string().get(..10).unwrap()
    );
    let pool = DbPool::connect(&db_url, Some(&schema), 8).await.unwrap();
    let owner = provision_owner_db(&pool.get().await.unwrap(), "LockOrg", "owner@lock.test")
        .await
        .unwrap();
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let (url, _state) = spawn_replica(pool.clone(), Arc::clone(&kms), false).await;
    create_group(&url, &owner.admin_token, "github.com/acme").await;
    let repo = "github.com/acme/boot-lock";
    enable_repo(&url, &owner.admin_token, repo).await;
    let now = now_ms();
    ingest(
        &url,
        &owner.admin_token,
        repo,
        vec![make_sess(
            "locked-sess-1",
            "codex",
            repo,
            now,
            "Locked Session",
            Some("live traffic row lock"),
            None,
            None,
            Vec::new(),
        )],
    )
    .await;

    let mut holder = pool.get().await.unwrap();
    let tx = holder.transaction().await.unwrap();
    tx.query_one(
        "SELECT pg_advisory_xact_lock($1)",
        &[&recall_team_server::db::SCHEMA_BOOTSTRAP_LOCK_KEY],
    )
    .await
    .unwrap();
    tx.query_one(
        "SELECT session_id FROM sessions WHERE session_id = 'locked-sess-1' FOR UPDATE",
        &[],
    )
    .await
    .unwrap();

    let replica_pool = tokio::time::timeout(
        Duration::from_secs(2),
        DbPool::connect(&db_url, Some(&schema), 1),
    )
    .await
    .expect("replica boot must skip DDL and not block on sessions row lock")
    .unwrap();
    let live_count: i64 = replica_pool
        .get()
        .await
        .unwrap()
        .query_one("SELECT COUNT(*) FROM sessions", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(live_count, 1);

    {
        let short_conn = replica_pool.get().await.unwrap();
        short_conn
            .batch_execute("SET lock_timeout = '150ms';")
            .await
            .unwrap();
    }
    let (short_url, _short_state) = spawn_replica(replica_pool, kms, false).await;
    let (st_busy, txt_busy) = post_json(
        format!("{short_url}/v1/query"),
        Some(owner.admin_token.clone()),
        TeamQueryRequest::RetractSession {
            session_id: "locked-sess-1".into(),
        },
    )
    .await;
    assert_eq!(
        st_busy, 503,
        "expected 503 on 55P03 lock_timeout: {txt_busy}"
    );
    let body_busy: ApiErrorBody = serde_json::from_str(&txt_busy).unwrap();
    assert_eq!(body_busy.code, "db_busy");

    tx.rollback().await.unwrap();
    drop(holder);

    {
        let setup = pool.get().await.unwrap();
        setup
            .batch_execute(
                "CREATE TABLE deadlock_probe (id INT PRIMARY KEY);
                 INSERT INTO deadlock_probe VALUES (1), (2);",
            )
            .await
            .unwrap();
    }
    let mut c1 = pool.get().await.unwrap();
    let mut c2 = pool.get().await.unwrap();
    let t1 = c1.transaction().await.unwrap();
    let t2 = c2.transaction().await.unwrap();
    t1.execute("UPDATE deadlock_probe SET id = 1 WHERE id = 1", &[])
        .await
        .unwrap();
    t2.execute("UPDATE deadlock_probe SET id = 2 WHERE id = 2", &[])
        .await
        .unwrap();
    let (r1, r2) = tokio::join!(
        t1.execute("UPDATE deadlock_probe SET id = 2 WHERE id = 2", &[]),
        t2.execute("UPDATE deadlock_probe SET id = 1 WHERE id = 1", &[])
    );
    let pg_err = match (r1, r2) {
        (Err(e), _) | (_, Err(e)) => e,
        (Ok(_), Ok(_)) => panic!("expected PostgreSQL 40P01 deadlock"),
    };
    assert_eq!(pg_err.as_db_error().map(|d| d.code().code()), Some("40P01"));
    let api_err = ApiError::internal(pg_err);
    assert_eq!(api_err.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(api_err.code, "db_busy");
}
