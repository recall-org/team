#[allow(dead_code)]
mod scale_support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{
    LocalEnvelopeKms, encrypt_blob, generate_random_32, now_ms, session_aad,
};
use recall_team_server::db::DbPool;
use recall_team_server::forge::GitHubApp;
use recall_team_server::ingest::EncryptedHeader;
use recall_team_server::kms::KmsProvider;
use recall_team_server::lineage_queue::{MAX_LINEAGE_JOB_ATTEMPTS, StepOutcome, step_lineage_job};
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use scale_support::{
    create_group, enable_repo, ingest, make_sess, post_json, seed_pr_and_commit, test_db_url,
};
use serde_json::json;
use sha2::Sha256;
use team_proto::api::{
    IngestDeltaBase, IngestReplaceBase, IngestV2BatchRequest, IngestV2BatchResponse,
    IngestV2SessionEntry, advance_message_chain, chain_to_hex,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;

async fn setup_guard_server(
    prefix: &str,
    gh_secret: Option<&[u8]>,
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
    let gh = gh_secret.map(|s| Arc::new(GitHubApp::new(s.to_vec()).unwrap()));
    let state = AppState::with_options(
        pool.clone(),
        Arc::clone(&kms),
        Duration::from_secs(300),
        gh,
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

fn pr_webhook_body(repo_slug: &str, num: i64, branch: &str, head: &str, merge: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "action": "closed",
        "repository": { "html_url": format!("https://github.com/acme/{repo_slug}"), "default_branch": "main" },
        "pull_request": {
            "number": num, "title": format!("PR {num}"), "state": "closed", "merged": true,
            "html_url": format!("https://github.com/acme/{repo_slug}/pull/{num}"),
            "created_at": "2026-10-15T10:00:00Z", "updated_at": "2026-10-15T11:00:00Z",
            "merged_at": "2026-10-15T11:00:00Z", "merge_commit_sha": merge,
            "head": { "ref": branch, "sha": head },
            "base": { "ref": "main", "sha": "0000000111111111111111111111111111111111" }
        }
    }))
    .unwrap()
}

fn post_signed_pr(url: &str, secret: &[u8], delivery: &str, body: &[u8]) -> (u16, String) {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    mac.update(body);
    let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .new_agent();
    let mut resp = agent
        .post(url)
        .header("Content-Type", "application/json")
        .header("X-GitHub-Event", "pull_request")
        .header("X-GitHub-Delivery", delivery)
        .header("X-Hub-Signature-256", &sig)
        .send(body)
        .unwrap();
    let code = resp.status().as_u16();
    (code, resp.body_mut().read_to_string().unwrap())
}

#[tokio::test]
async fn concurrent_duplicate_webhooks_dedup_atomically_and_max_attempts_fail_cleanly() {
    let Some((url, pool, _kms, state, token, tid)) =
        setup_guard_server("p2wh", Some(b"whsec_audit_dedup")).await
    else {
        return;
    };
    let repo = "github.com/acme/dedup-wh";
    enable_repo(&url, &token, repo).await;
    let pr_ts = 1_792_062_000_000i64;
    let pid: String = {
        let db = pool.get().await.unwrap();
        let id: String = db
            .query_one(
                "SELECT id FROM projects WHERE canonical_remote = $1",
                &[&repo],
            )
            .await
            .unwrap()
            .get(0);
        seed_pr_and_commit(
            &db,
            &id,
            55,
            "feat/dedup",
            "5555555111111111111111111111111111111111",
            &["src/dedup.rs".into()],
            pr_ts - 60_000,
            pr_ts,
        )
        .await;
        id
    };
    ingest(
        &url,
        &token,
        repo,
        vec![make_sess(
            "s-dedup",
            "codex",
            repo,
            pr_ts - 30_000,
            "Dedup",
            Some("work"),
            Some("feat/dedup"),
            Some("5555555111111111111111111111111111111111"),
            vec![],
        )],
    )
    .await;

    let (st_f, txt_f) = post_json(
        format!("{url}/v1/admin/tenant/forge"),
        Some(token.clone()),
        json!({ "webhook_secret": "whsec_audit_dedup" }),
    )
    .await;
    assert_eq!(st_f, 200, "forge failed: {txt_f}");

    let body = pr_webhook_body(
        "dedup-wh",
        55,
        "feat/dedup",
        "5555555111111111111111111111111111111111",
        "6666666111111111111111111111111111111111",
    );
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let wh_url = format!("{url}/v1/webhooks/github/{tid}");
        let b = body.clone();
        tasks.push(tokio::task::spawn_blocking(move || {
            post_signed_pr(&wh_url, b"whsec_audit_dedup", "deliv-race-55", &b)
        }));
    }
    let mut non_dup = 0usize;
    let mut dup = 0usize;
    for t in tasks {
        let (code, txt) = t.await.unwrap();
        assert_eq!(code, 200, "webhook failed: {txt}");
        let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
        if v["status"] == "duplicate" {
            dup += 1;
        } else {
            non_dup += 1;
        }
    }
    assert_eq!(non_dup, 1, "exactly one concurrent delivery must win");
    assert_eq!(dup, 3, "three concurrent duplicates must be deduplicated");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let rem: i64 = pool
            .get()
            .await
            .unwrap()
            .query_one("SELECT COUNT(*) FROM webhook_lineage_jobs", &[])
            .await
            .unwrap()
            .get(0);
        if rem == 0 {
            break;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let exhausted_id: i64 = {
        let db = pool.get().await.unwrap();
        db.query_one(
            "INSERT INTO webhook_lineage_jobs (
                tenant_id, project_id, scope_json, linked_done, status, attempts,
                next_run_at_ms, lease_until_ms, created_at_ms, updated_at_ms
             ) VALUES ($1, $2, '{}', TRUE, 'pending', $3, 1, 1, 1, 1)
             RETURNING id",
            &[&tid, &pid, &MAX_LINEAGE_JOB_ATTEMPTS],
        )
        .await
        .unwrap()
        .get(0)
    };
    let outcome = match step_lineage_job(&state, Some(exhausted_id)).await {
        Ok(o) => o,
        Err(e) => panic!("step_lineage_job failed: {} ({})", e.code, e.message),
    };
    assert_eq!(outcome, StepOutcome::NoRunnableJob);
    let status: String = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT status FROM webhook_lineage_jobs WHERE id = $1",
            &[&exhausted_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(status, "failed");
}

#[tokio::test]
async fn kms_revoked_defers_job_until_restore_and_corrupt_row_does_not_poison_slice() {
    let Some((url, pool, _kms, state, token, tid)) =
        setup_guard_server("p2kms", Some(b"whsec_kms_defer")).await
    else {
        return;
    };
    let repo = "github.com/acme/kms-defer";
    enable_repo(&url, &token, repo).await;
    let pr_ts = 1_792_062_000_000i64;
    ingest(
        &url,
        &token,
        repo,
        vec![
            make_sess(
                "s-corrupt",
                "codex",
                repo,
                pr_ts - 35_000,
                "Corrupt",
                Some("corrupt row"),
                Some("feat/kms-defer"),
                Some("7777777111111111111111111111111111111111"),
                vec![],
            ),
            make_sess(
                "s-healthy",
                "codex",
                repo,
                pr_ts - 30_000,
                "Healthy",
                Some("healthy row"),
                Some("feat/kms-defer"),
                Some("7777777111111111111111111111111111111111"),
                vec![],
            ),
        ],
    )
    .await;

    let pid: String = {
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
            "UPDATE sessions SET encrypted_header = $3 WHERE project_id = $1 AND session_id = $2",
            &[&pid, &"s-corrupt", &vec![0xdeu8, 0xad, 0xbe, 0xef]],
        )
        .await
        .unwrap();
        pid
    };

    let (st_rev, _) = post_json(
        format!("{url}/v1/admin/flush-keys"),
        Some(token.clone()),
        json!({ "revoke_kms": true }),
    )
    .await;
    assert_eq!(st_rev, 200);

    let body = pr_webhook_body(
        "kms-defer",
        77,
        "feat/kms-defer",
        "7777777111111111111111111111111111111111",
        "8888888111111111111111111111111111111111",
    );
    let wh_url = format!("{url}/v1/webhooks/github");
    let (code, txt) = tokio::task::spawn_blocking(move || {
        post_signed_pr(&wh_url, b"whsec_kms_defer", "deliv-kms-77", &body)
    })
    .await
    .unwrap();
    assert_eq!(code, 200, "webhook failed: {txt}");
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(v["status"], "queued");

    let job_id: i64 = {
        let db = pool.get().await.unwrap();
        let row = db
            .query_one(
                "SELECT id, status, attempts, lease_until_ms, last_error
                 FROM webhook_lineage_jobs WHERE tenant_id = $1 AND project_id = $2",
                &[&tid, &pid],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, String>(1), "pending");
        assert_eq!(row.get::<_, i32>(2), 0);
        assert_eq!(row.get::<_, Option<i64>>(3), None);
        assert_eq!(
            row.get::<_, Option<String>>(4).as_deref(),
            Some("tenant kms grant revoked")
        );
        row.get(0)
    };

    let (st_res, _) = post_json(
        format!("{url}/v1/admin/flush-keys"),
        Some(token.clone()),
        json!({ "restore_kms": true }),
    )
    .await;
    assert_eq!(st_res, 200);
    {
        let db = pool.get().await.unwrap();
        db.execute(
            "UPDATE webhook_lineage_jobs SET next_run_at_ms = 0 WHERE id = $1",
            &[&job_id],
        )
        .await
        .unwrap();
    }
    loop {
        match step_lineage_job(&state, Some(job_id)).await {
            Ok(StepOutcome::SliceCompletedMoreRemains(_)) => continue,
            Ok(StepOutcome::JobFinished(_)) => break,
            Ok(StepOutcome::NoRunnableJob) => {
                let exists = pool
                    .get()
                    .await
                    .unwrap()
                    .query_opt(
                        "SELECT 1 FROM webhook_lineage_jobs WHERE id = $1",
                        &[&job_id],
                    )
                    .await
                    .unwrap()
                    .is_some();
                if !exists {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Ok(other) => panic!("unexpected outcome: {other:?}"),
            Err(e) => panic!("step failed: {} ({})", e.code, e.message),
        }
    }

    let db = pool.get().await.unwrap();
    let rem: i64 = db
        .query_one("SELECT COUNT(*) FROM webhook_lineage_jobs", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(rem, 0);
    let linked: Vec<String> = db
        .query(
            "SELECT session_id FROM session_lineage_links WHERE project_id = $1 AND pr_number = 77",
            &[&pid],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(linked, vec!["s-healthy".to_string()]);
}

#[tokio::test]
async fn legacy_chain_backfill_cas_rewind_and_empty_stale_delta_guard() {
    let Some((url, pool, kms, _state, token, tid)) = setup_guard_server("p2cas", None).await else {
        return;
    };
    let repo = "github.com/acme/cas-rewind";
    enable_repo(&url, &token, repo).await;
    let t0 = now_ms() - 60_000;
    let mk_msg = |seq: u32, ts: i64, text: &str| TeamMessage {
        seq,
        role: if seq % 2 == 1 { "user" } else { "assistant" }.into(),
        content: text.into(),
        timestamp: Some(ts),
    };
    let (m1, m2, m3, m4) = (
        mk_msg(1, t0, "t1"),
        mk_msg(2, t0 + 1_000, "t2"),
        mk_msg(3, t0 + 2_000, "t3"),
        mk_msg(4, t0 + 3_000, "t4"),
    );
    let e0 = chain_to_hex([0u8; 32]);
    let mut legacy = make_sess(
        "s-legacy",
        "codex",
        repo,
        t0 + 1_000,
        "Legacy",
        None,
        None,
        None,
        vec![],
    );
    legacy.started_at = t0;
    legacy.messages = vec![m1.clone(), m2.clone()];
    ingest(&url, &token, repo, vec![legacy.clone()]).await;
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
        let ph1 = EncryptedHeader {
            title: "Legacy".into(),
            message_count: Some(2),
            event_count: Some(0),
            msg_chain: None,
            ev_chain: None,
            ..EncryptedHeader::default()
        };
        let enc_hdr = encrypt_blob(
            &dek,
            &session_aad(&tid, &pid, "s-legacy", "header"),
            &serde_json::to_vec(&ph1).unwrap(),
        )
        .unwrap();
        db.execute(
            "UPDATE sessions SET encrypted_header = $3 WHERE project_id = $1 AND session_id = $2",
            &[&pid, &"s-legacy", &enc_hdr],
        )
        .await
        .unwrap();
    }
    let send_v2 = |entries: Vec<IngestV2SessionEntry>| {
        let u = format!("{url}/v1/sessions/ingest-v2");
        let tok = token.clone();
        async move {
            let (st, txt) = post_json(
                u,
                Some(tok),
                IngestV2BatchRequest {
                    repo_remote: repo.into(),
                    entries,
                },
            )
            .await;
            assert_eq!(st, 200, "v2 failed: {txt}");
            serde_json::from_str::<IngestV2BatchResponse>(&txt).unwrap()
        }
    };
    let mut div_tied = legacy.clone();
    div_tied.messages = vec![mk_msg(1, t0, "div_1"), m2.clone(), m3.clone()];
    assert!(
        send_v2(vec![IngestV2SessionEntry {
            session: div_tied,
            delta: None,
            replace_base: None
        }])
        .await
        .conflict_forks
        .contains_key("s-legacy")
    );
    let mut ext_sb = legacy;
    ext_sb.updated_at = Some(t0 + 500);
    ext_sb.messages = vec![m1.clone(), m2.clone(), m3.clone()];
    assert_eq!(
        send_v2(vec![IngestV2SessionEntry {
            session: ext_sb,
            delta: None,
            replace_base: None
        }])
        .await
        .accepted_ids,
        vec!["s-legacy".to_string()]
    );

    let mut rw = make_sess(
        "s-rw",
        "gemini",
        repo,
        t0 + 3_000,
        "Fresh Title",
        None,
        Some("feat/rw"),
        None,
        vec![],
    );
    rw.started_at = t0;
    rw.messages = vec![m1.clone(), m2.clone(), m3.clone(), m4];
    let chain4 = chain_to_hex(advance_message_chain([0u8; 32], &rw.messages));
    send_v2(vec![IngestV2SessionEntry {
        session: rw.clone(),
        delta: None,
        replace_base: None,
    }])
    .await;
    let mut stale_empty = rw.clone();
    stale_empty.title = "Old Stale Title".into();
    stale_empty.updated_at = Some(t0 + 1_000);
    stale_empty.messages = vec![];
    send_v2(vec![IngestV2SessionEntry {
        session: stale_empty,
        delta: Some(IngestDeltaBase {
            base_message_count: 4,
            base_event_count: 0,
            base_msg_chain: chain4.clone(),
            base_ev_chain: e0.clone(),
            expected_msg_chain: chain4.clone(),
            expected_ev_chain: e0.clone(),
        }),
        replace_base: None,
    }])
    .await;
    let get_hit = || {
        let u = format!("{url}/v1/query");
        let tok = token.clone();
        async move {
            let (_, txt) = post_json(
                u,
                Some(tok),
                TeamQueryRequest::GetSession {
                    session_id: "s-rw".into(),
                },
            )
            .await;
            let TeamQueryResponse::Hits { mut hits } = serde_json::from_str(&txt).unwrap() else {
                panic!("expected Hits: {txt}");
            };
            hits.remove(0)
        }
    };
    assert_eq!(get_hit().await.title.as_deref(), Some("Fresh Title"));
    let stale_cas = IngestReplaceBase {
        prev_message_count: 2,
        prev_event_count: 0,
        prev_msg_chain: chain_to_hex(advance_message_chain([0u8; 32], &[m1.clone(), m2.clone()])),
        prev_ev_chain: e0.clone(),
        prev_revision: None,
    };
    let mut stale_trunc = rw.clone();
    stale_trunc.updated_at = Some(t0 + 9_000);
    stale_trunc.messages = vec![m1.clone(), m2.clone()];
    assert_eq!(
        send_v2(vec![IngestV2SessionEntry {
            session: stale_trunc.clone(),
            delta: None,
            replace_base: Some(stale_cas)
        }])
        .await
        .skipped_stale_ids,
        vec!["s-rw".to_string()]
    );
    let cas4 = IngestReplaceBase {
        prev_message_count: 4,
        prev_event_count: 0,
        prev_msg_chain: chain4,
        prev_ev_chain: e0,
        prev_revision: None,
    };
    stale_trunc.updated_at = Some(t0 + 10_000);
    assert_eq!(
        send_v2(vec![IngestV2SessionEntry {
            session: stale_trunc,
            delta: None,
            replace_base: Some(cas4)
        }])
        .await
        .accepted_ids,
        vec!["s-rw".to_string()]
    );
    assert_eq!(get_hit().await.messages.len(), 2);
    let mut branched = rw;
    branched.updated_at = Some(t0 + 11_000);
    branched.messages = vec![m1, m2, mk_msg(3, t0 + 11_000, "turn_3_rewound")];
    assert_eq!(
        send_v2(vec![IngestV2SessionEntry {
            session: branched,
            delta: None,
            replace_base: None
        }])
        .await
        .accepted_ids,
        vec!["s-rw".to_string()]
    );
    let h_rw = get_hit().await;
    assert_eq!(h_rw.messages.len(), 3);
    assert_eq!(h_rw.messages[2].content, "turn_3_rewound");
}
