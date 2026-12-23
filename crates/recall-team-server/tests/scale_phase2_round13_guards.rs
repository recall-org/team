#[allow(dead_code)]
mod scale_support;

use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::DbPool;
use recall_team_server::kms::KmsProvider;
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use scale_support::{create_group, enable_repo, file_ev, make_sess, post_json, test_db_url};
use serde_json::json;
use sha2::Sha256;
use team_proto::api::{
    ActivateInviteRequest, ActivateInviteResponse, IngestDeltaBase, IngestV2BatchRequest,
    IngestV2BatchResponse, IngestV2SessionEntry, InviteUserRequest, InviteUserResponse, Role,
    advance_message_chain, chain_to_hex,
};
use team_proto::federation::{TeamHit, TeamMessage, TeamQueryRequest, TeamQueryResponse};
use team_proto::tokenizer::hmac_blind_hashes_i64;
use tokio::net::TcpListener;

async fn setup_r13(
    prefix: &str,
) -> Option<(String, DbPool, Arc<LocalEnvelopeKms>, String, String)> {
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

fn mk_msg(seq: u32, role: &str, ts: i64, text: &str) -> TeamMessage {
    TeamMessage {
        seq,
        role: role.into(),
        content: text.into(),
        timestamp: Some(ts),
    }
}

async fn accept_v2(url: &str, token: &str, repo: &str, entries: Vec<IngestV2SessionEntry>) {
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
    let resp: IngestV2BatchResponse = serde_json::from_str(&txt).unwrap();
    assert_eq!(resp.accepted, 1);
}

fn full_entry(session: team_proto::api::IngestSessionPayload) -> IngestV2SessionEntry {
    IngestV2SessionEntry {
        session,
        delta: None,
        replace_base: None,
    }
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

async fn invite_dev(url: &str, owner_token: &str, email: &str) -> String {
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
    act.token
}

async fn post_webhook(
    url: &str,
    tenant_id: &str,
    secret: &str,
    event: &str,
    delivery: &str,
    payload: serde_json::Value,
) {
    let body = serde_json::to_vec(&payload).unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(&body);
    let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    let wh_url = format!("{url}/v1/webhooks/github/{tenant_id}");
    let ev = event.to_string();
    let del = delivery.to_string();
    let (st, txt) = tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut resp = agent
            .post(&wh_url)
            .header("Content-Type", "application/json")
            .header("X-GitHub-Event", &ev)
            .header("X-GitHub-Delivery", &del)
            .header("X-Hub-Signature-256", &sig)
            .send(&body[..])
            .unwrap();
        (
            resp.status().as_u16(),
            resp.body_mut().read_to_string().unwrap(),
        )
    })
    .await
    .unwrap();
    assert_eq!(st, 200, "webhook failed: {txt}");
}

async fn wait_webhook_jobs_drained(pool: &DbPool) {
    for _ in 0..80 {
        let pending: i64 = pool
            .get()
            .await
            .unwrap()
            .query_one(
                "SELECT COUNT(*) FROM webhook_lineage_jobs WHERE status IN ('pending', 'running')",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        if pending == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("webhook_lineage_jobs did not drain");
}

#[allow(clippy::too_many_arguments)]
async fn send_pr_wh(
    url: &str,
    tid: &str,
    secret: &str,
    del: &str,
    num: i64,
    merged: bool,
    branch: &str,
    head: &str,
    msha: Option<&str>,
    upd: &str,
    files: &[&str],
) {
    let state = if merged { "closed" } else { "open" };
    let merged_at = merged.then_some(upd);
    post_webhook(
        url,
        tid,
        secret,
        "pull_request",
        del,
        json!({
            "action": if merged { "closed" } else { "opened" },
            "repository": { "full_name": "acme/r13-sha", "default_branch": "main" },
            "pull_request": {
                "number": num, "title": "Squash Feature", "state": state, "merged": merged,
                "head": { "ref": branch, "sha": head },
                "base": { "ref": "main", "sha": "0".repeat(40) },
                "merge_commit_sha": msha,
                "created_at": "2026-12-01T10:00:00Z", "updated_at": upd, "merged_at": merged_at,
                "changed_files_paths": files
            }
        }),
    )
    .await;
}

#[tokio::test]
async fn open_to_merged_updates_merge_sha_and_late_open_never_pollutes_commits() {
    let Some((url, pool, _kms, owner_token, tid)) = setup_r13("r13sha").await else {
        return;
    };
    let repo = "github.com/acme/r13-sha";
    enable_repo(&url, &owner_token, repo).await;
    let dev_token = invite_dev(&url, &owner_token, "dev@r13sha.test").await;
    let secret = "whsec_r13_sha_test";
    let (st, txt) = post_json(
        format!("{url}/v1/admin/tenant/forge"),
        Some(owner_token),
        json!({ "webhook_secret": secret }),
    )
    .await;
    assert_eq!(st, 200, "set forge failed: {txt}");

    let test_merge_sha = "1".repeat(40);
    let real_squash_sha = "9".repeat(40);
    let stale_open_sha = "8".repeat(40);
    let head_sha = "7".repeat(40);

    send_pr_wh(
        &url,
        &tid,
        secret,
        "del-r13-open",
        42,
        false,
        "feat/squash-42",
        &head_sha,
        Some(&test_merge_sha),
        "2026-12-01T10:05:00Z",
        &["src/final.rs"],
    )
    .await;
    send_pr_wh(
        &url,
        &tid,
        secret,
        "del-r13-merge",
        42,
        true,
        "feat/squash-42",
        &head_sha,
        Some(&real_squash_sha),
        "2026-12-01T11:00:00Z",
        &["src/final.rs"],
    )
    .await;
    send_pr_wh(
        &url,
        &tid,
        secret,
        "del-r13-late-open",
        42,
        false,
        "feat/squash-42",
        &head_sha,
        Some(&stale_open_sha),
        "2026-12-01T10:15:00Z",
        &["src/abandoned_only.rs"],
    )
    .await;

    post_webhook(
        &url,
        &tid,
        secret,
        "push",
        "del-r13-revert-push",
        json!({
            "ref": "refs/heads/main",
            "repository": { "full_name": "acme/r13-sha", "default_branch": "main" },
            "commits": [{
                "id": "c".repeat(40),
                "message": format!("Revert \"Squash Feature\"\n\nThis reverts commit {real_squash_sha}."),
                "timestamp": "2026-12-01T12:00:00Z",
                "added": [],
                "modified": ["src/final.rs"],
                "removed": []
            }]
        }),
    )
    .await;
    wait_webhook_jobs_drained(&pool).await;

    let db = pool.get().await.unwrap();
    let pid: String = db
        .query_one(
            "SELECT id FROM projects WHERE canonical_remote = $1",
            &[&repo],
        )
        .await
        .unwrap()
        .get(0);
    let pr_row = db
        .query_one(
            "SELECT merge_commit_sha, superseded_by_pr, touched_files
             FROM project_pull_requests WHERE project_id = $1 AND pr_number = 42",
            &[&pid],
        )
        .await
        .unwrap();
    assert_eq!(
        pr_row.get::<_, Option<String>>(0).as_deref(),
        Some(real_squash_sha.as_str())
    );
    assert_eq!(pr_row.get::<_, Option<i64>>(1), Some(0));
    let files: Vec<String> = pr_row.get(2);
    assert!(!files.contains(&"src/abandoned_only.rs".to_string()));

    let stale_commit_cnt: i64 = db
        .query_one(
            "SELECT COUNT(*) FROM project_commits WHERE project_id = $1 AND commit_sha = ANY($2::TEXT[])",
            &[&pid, &vec![test_merge_sha, stale_open_sha]],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stale_commit_cnt, 0);

    let bystander_sid = "s-r13-abandoned-only";
    let mut s_by = make_sess(
        bystander_sid,
        "claude-code",
        repo,
        1_796_121_000_000,
        "Unrelated Work",
        Some("touches abandoned file"),
        Some("feat/unrelated-abandoned"),
        None,
        vec![file_ev(1, "src/abandoned_only.rs")],
    );
    s_by.started_at = 1_796_120_000_000;
    accept_v2(&url, &dev_token, repo, vec![full_entry(s_by)]).await;
    let by_merged: bool = db
        .query_one(
            "SELECT is_merged_pr FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid, &bystander_sid],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!by_merged);

    db.execute(
        "INSERT INTO project_pull_requests (
            project_id, pr_number, title, state, head_branch, base_branch,
            head_sha, merge_commit_sha, is_default_branch, touched_files,
            opened_at_ms, updated_at_ms, merged_at_ms
         ) VALUES ($1, 43, 'Open Provisional', 'open', 'feat/null-sha', 'main',
            $2, $3, TRUE, ARRAY['src/null_sha.rs'], 1796120000000, 1796120100000, NULL)",
        &[&pid, &"6".repeat(40), &"5".repeat(40)],
    )
    .await
    .unwrap();
    send_pr_wh(
        &url,
        &tid,
        secret,
        "del-r13-merge-null-sha",
        43,
        true,
        "feat/null-sha",
        &"6".repeat(40),
        None,
        "2026-12-01T11:00:00Z",
        &[],
    )
    .await;
    let pr43_sha: Option<String> = db
        .query_one(
            "SELECT merge_commit_sha FROM project_pull_requests WHERE project_id = $1 AND pr_number = 43",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0);
    assert!(pr43_sha.is_none());
}

#[tokio::test]
async fn unrelated_pushes_keep_merged_pr_seq_stable_and_reverse_batch_plus_preserve_meta_stay_clean()
 {
    let Some((url, pool, kms, owner_token, tid)) = setup_r13("r13seq").await else {
        return;
    };
    let repo = "github.com/acme/r13-seq";
    enable_repo(&url, &owner_token, repo).await;
    let dev_token = invite_dev(&url, &owner_token, "dev@r13seq.test").await;
    let secret = "whsec_r13_seq_test";
    let (st, txt) = post_json(
        format!("{url}/v1/admin/tenant/forge"),
        Some(owner_token),
        json!({ "webhook_secret": secret }),
    )
    .await;
    assert_eq!(st, 200, "set forge failed: {txt}");

    let db = pool.get().await.unwrap();
    let pid: String = db
        .query_one(
            "SELECT id FROM projects WHERE canonical_remote = $1",
            &[&repo],
        )
        .await
        .unwrap()
        .get(0);
    let now = now_ms();
    db.execute(
        "INSERT INTO project_pull_requests (
            project_id, pr_number, title, state, head_branch, base_branch,
            head_sha, merge_commit_sha, is_default_branch, touched_files,
            opened_at_ms, updated_at_ms, merged_at_ms
         ) VALUES ($1, 10, 'Merged PR 10', 'merged', 'feat/old-10', 'main',
            $2, $3, TRUE, ARRAY['src/old10.rs'], $4, $5, $5)",
        &[
            &pid,
            &"a".repeat(40),
            &"b".repeat(40),
            &(now - 86_400_000),
            &(now - 80_000_000),
        ],
    )
    .await
    .unwrap();
    let seq_before: i64 = db
        .query_one("SELECT merged_pr_seq FROM projects WHERE id = $1", &[&pid])
        .await
        .unwrap()
        .get(0);
    assert!(seq_before >= 1);

    let active_sid = "s-r13-active-seq";
    let s_active = make_sess(
        active_sid,
        "claude-code",
        repo,
        now - 20_000,
        "Active Seq",
        Some("active work"),
        Some("feat/active-13"),
        None,
        vec![],
    );
    accept_v2(&url, &dev_token, repo, vec![full_entry(s_active)]).await;
    let eval_before: i64 = db
        .query_one(
            "SELECT lineage_eval_seq FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid, &active_sid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(eval_before, seq_before);

    post_webhook(
        &url,
        &tid,
        secret,
        "push",
        "del-r13-unrelated-push",
        json!({
            "ref": "refs/heads/feat/completely-unrelated",
            "repository": { "full_name": "acme/r13-seq", "default_branch": "main" },
            "commits": [{
                "id": "e".repeat(40),
                "message": "active dev push",
                "timestamp": "2026-12-15T10:00:00Z",
                "added": ["src/unrelated.rs"],
                "modified": [],
                "removed": []
            }]
        }),
    )
    .await;
    wait_webhook_jobs_drained(&pool).await;
    let seq_after: i64 = db
        .query_one("SELECT merged_pr_seq FROM projects WHERE id = $1", &[&pid])
        .await
        .unwrap()
        .get(0);
    assert_eq!(seq_after, seq_before);

    db.execute(
        "INSERT INTO session_lineage_links (
            project_id, session_id, pr_number, confidence_tier, confidence_score,
            matched_signals, matched_files, updated_at_ms
         ) VALUES ($1, $2, 10, 'exact_sha', 98, ARRAY['exact_sha'], ARRAY['src/old10.rs'], $3)",
        &[&pid, &active_sid, &now],
    )
    .await
    .unwrap();
    let eval_after_link: i64 = db
        .query_one(
            "SELECT lineage_eval_seq FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid, &active_sid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(eval_after_link, 0);

    let wrapped_dek: Vec<u8> = db
        .query_one("SELECT wrapped_dek FROM projects WHERE id = $1", &[&pid])
        .await
        .unwrap()
        .get(0);
    let dek = kms.unwrap_dek(&wrapped_dek).unwrap();

    let rev_sid = "s-r13-rev-order";
    let m1 = mk_msg(1, "user", now - 50_000, "msg one");
    let m2 = mk_msg(2, "assistant", now - 45_000, "msg two");
    let m3 = mk_msg(3, "user", now - 42_000, "msg three");
    let mut s_long_old = make_sess(
        rev_sid,
        "claude-code",
        repo,
        now - 42_000,
        "Zxoldbatchtoken",
        None,
        Some("feat/old-batch"),
        None,
        vec![],
    );
    s_long_old.messages = vec![m1.clone(), m2.clone(), m3.clone()];
    let mut s_short_new = make_sess(
        rev_sid,
        "claude-code",
        repo,
        now - 20_000,
        "Qvnewbatchtoken",
        None,
        Some("feat/new-batch"),
        None,
        vec![],
    );
    s_short_new.summary = Some("Qvnewsummarytoken".into());
    s_short_new.messages = vec![m1.clone(), m2.clone()];
    accept_v2(
        &url,
        &dev_token,
        repo,
        vec![full_entry(s_long_old), full_entry(s_short_new)],
    )
    .await;
    let hit = get_hit(&url, &dev_token, rev_sid).await;
    assert_eq!(hit.title.as_deref(), Some("Qvnewbatchtoken"));
    assert_eq!(hit.messages.len(), 3);

    let m4 = mk_msg(4, "assistant", now - 35_000, "msg four");
    let mut s_old_full = make_sess(
        rev_sid,
        "claude-code",
        repo,
        now - 35_000,
        "Zxoldfulltoken",
        None,
        Some("feat/old-full"),
        None,
        vec![],
    );
    s_old_full.messages = vec![m1.clone(), m2.clone(), m3.clone(), m4.clone()];
    accept_v2(&url, &dev_token, repo, vec![full_entry(s_old_full)]).await;

    let m5 = mk_msg(5, "user", now - 30_000, "msg five");
    let c4 = chain_to_hex(advance_message_chain(
        [0u8; 32],
        &[m1.clone(), m2.clone(), m3.clone(), m4.clone()],
    ));
    let c5 = chain_to_hex(advance_message_chain(
        [0u8; 32],
        &[m1, m2, m3, m4, m5.clone()],
    ));
    let mut d_old = make_sess(
        rev_sid,
        "claude-code",
        repo,
        now - 30_000,
        "Zxolddeltatoken",
        None,
        Some("feat/old-delta"),
        None,
        vec![],
    );
    d_old.messages = vec![m5];
    accept_v2(
        &url,
        &dev_token,
        repo,
        vec![IngestV2SessionEntry {
            session: d_old,
            delta: Some(IngestDeltaBase {
                base_message_count: 4,
                base_event_count: 0,
                base_msg_chain: c4,
                base_ev_chain: chain_to_hex([0u8; 32]),
                expected_msg_chain: c5,
                expected_ev_chain: chain_to_hex([0u8; 32]),
            }),
            replace_base: None,
        }],
    )
    .await;

    let stored_hashes: Vec<i64> = db
        .query_one(
            "SELECT blind_hashes FROM session_search_index WHERE project_id = $1 AND session_id = $2",
            &[&pid, &rev_sid],
        )
        .await
        .unwrap()
        .get(0);
    for stale_kw in ["Zxoldbatchtoken", "Zxoldfulltoken", "Zxolddeltatoken"] {
        let stale_hashes = hmac_blind_hashes_i64(&dek, stale_kw);
        assert!(!stale_hashes.is_empty());
        assert!(
            stale_hashes.iter().all(|h| !stored_hashes.contains(h)),
            "stale keyword {stale_kw} leaked into blind_hashes"
        );
    }
    let kept_hashes = hmac_blind_hashes_i64(&dek, "Qvnewbatchtoken");
    assert!(kept_hashes.iter().all(|h| stored_hashes.contains(h)));
}
