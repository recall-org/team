#[allow(dead_code)]
mod scale_support;

use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::DbPool;
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use scale_support::{create_group, enable_repo, file_ev, make_sess, post_json, test_db_url};
use serde_json::json;
use sha2::Sha256;
use team_proto::api::{
    ActivateInviteRequest, ActivateInviteResponse, IngestDeltaBase, IngestEventPayload,
    IngestV2BatchRequest, IngestV2BatchResponse, IngestV2SessionEntry, InviteUserRequest,
    InviteUserResponse, Role, advance_event_chain, advance_message_chain, chain_to_hex,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest};
use tokio::net::TcpListener;

async fn setup_r12(prefix: &str) -> Option<(String, DbPool, String, String)> {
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
    Some((url, pool, owner.admin_token, owner.tenant_id))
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

fn full_entry(session: team_proto::api::IngestSessionPayload) -> IngestV2SessionEntry {
    IngestV2SessionEntry {
        session,
        delta: None,
        replace_base: None,
    }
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

#[tokio::test]
async fn delta_merged_guard_uses_trigger_coherent_seq_and_invalidates_on_changes() {
    let Some((url, pool, owner_token, _tid)) = setup_r12("r12seq").await else {
        return;
    };
    let repo = "github.com/acme/r12-seq";
    enable_repo(&url, &owner_token, repo).await;
    let dev_token = invite_dev(&url, &owner_token, "dev@r12seq.test").await;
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
         ) VALUES ($1, 10, 'Other PR', 'merged', 'feat/other', 'main',
            $2, $3, TRUE, ARRAY['src/other.rs'], $4, $5, $5)",
        &[
            &pid,
            &"1".repeat(40),
            &"2".repeat(40),
            &(now - 60_000),
            &(now - 30_000),
        ],
    )
    .await
    .unwrap();
    let seq1: i64 = db
        .query_one("SELECT merged_pr_seq FROM projects WHERE id = $1", &[&pid])
        .await
        .unwrap()
        .get(0);
    assert!(seq1 >= 1);

    let s1_id = "s-r12-seq-fast";
    let m1 = mk_msg(1, "user", now - 20_000, "initial work");
    let mut s1 = make_sess(
        s1_id,
        "claude-code",
        repo,
        now - 20_000,
        "Active Work",
        None,
        Some("feat/active"),
        Some(&"a".repeat(40)),
        vec![file_ev(1, "src/active.rs")],
    );
    s1.messages = vec![m1.clone()];
    let r0 = send_v2(&url, &dev_token, repo, vec![full_entry(s1.clone())]).await;
    assert_eq!(r0.accepted, 1);
    let eval1: i64 = db
        .query_one(
            "SELECT lineage_eval_seq FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid, &s1_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(eval1, seq1);

    let m2 = mk_msg(2, "assistant", now - 15_000, "delta one");
    let c1m = chain_to_hex(advance_message_chain([0u8; 32], std::slice::from_ref(&m1)));
    let c2m = chain_to_hex(advance_message_chain([0u8; 32], &[m1.clone(), m2.clone()]));
    let c1e = chain_to_hex(advance_event_chain([0u8; 32], &s1.events));
    let mut d1 = s1.clone();
    d1.updated_at = Some(now - 15_000);
    d1.messages = vec![m2.clone()];
    d1.events = vec![];
    let r1 = send_v2(
        &url,
        &dev_token,
        repo,
        vec![IngestV2SessionEntry {
            session: d1,
            delta: Some(IngestDeltaBase {
                base_message_count: 1,
                base_event_count: 1,
                base_msg_chain: c1m,
                base_ev_chain: c1e.clone(),
                expected_msg_chain: c2m.clone(),
                expected_ev_chain: c1e.clone(),
            }),
            replace_base: None,
        }],
    )
    .await;
    assert_eq!(r1.accepted, 1);

    db.execute(
        "INSERT INTO project_pull_requests (
            project_id, pr_number, title, state, head_branch, base_branch,
            head_sha, merge_commit_sha, is_default_branch, touched_files,
            opened_at_ms, updated_at_ms, merged_at_ms
         ) VALUES ($1, 11, 'Active PR', 'merged', 'feat/active', 'main',
            $2, $3, TRUE, ARRAY['src/active.rs'], $4, $5, $5)",
        &[
            &pid,
            &"a".repeat(40),
            &"b".repeat(40),
            &(now - 25_000),
            &(now - 10_000),
        ],
    )
    .await
    .unwrap();
    let seq2: i64 = db
        .query_one("SELECT merged_pr_seq FROM projects WHERE id = $1", &[&pid])
        .await
        .unwrap()
        .get(0);
    assert!(seq2 > seq1);

    let m3 = mk_msg(3, "user", now - 5_000, "blocked after merge");
    let c3m = chain_to_hex(advance_message_chain([0u8; 32], &[m1, m2, m3.clone()]));
    let mut d2 = s1.clone();
    d2.updated_at = Some(now - 5_000);
    d2.messages = vec![m3];
    d2.events = vec![];
    let r2 = send_v2(
        &url,
        &dev_token,
        repo,
        vec![IngestV2SessionEntry {
            session: d2,
            delta: Some(IngestDeltaBase {
                base_message_count: 2,
                base_event_count: 1,
                base_msg_chain: c2m,
                base_ev_chain: c1e.clone(),
                expected_msg_chain: c3m,
                expected_ev_chain: c1e,
            }),
            replace_base: None,
        }],
    )
    .await;
    assert!(r2.skipped_retracted_ids.contains(&s1_id.to_string()));

    let s2_id = "s-r12-seq-corrupt";
    let sm1 = mk_msg(1, "user", now - 10_000, "clean session");
    let mut s2 = make_sess(
        s2_id,
        "claude-code",
        repo,
        now - 10_000,
        "Clean S2",
        None,
        Some("feat/other-clean"),
        None,
        vec![],
    );
    s2.messages = vec![sm1.clone()];
    assert_eq!(
        send_v2(&url, &dev_token, repo, vec![full_entry(s2.clone())])
            .await
            .accepted,
        1
    );
    db.execute(
        "UPDATE sessions SET encrypted_events = $3 WHERE project_id = $1 AND session_id = $2",
        &[&pid, &s2_id, &vec![0xFFu8; 24]],
    )
    .await
    .unwrap();
    let eval_reset: i64 = db
        .query_one(
            "SELECT lineage_eval_seq FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid, &s2_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(eval_reset, 0);
    let sm2 = mk_msg(2, "assistant", now - 4_000, "after corrupt");
    let mut sd = s2.clone();
    sd.updated_at = Some(now - 4_000);
    sd.messages = vec![sm2.clone()];
    let r_corrupt = send_v2(
        &url,
        &dev_token,
        repo,
        vec![IngestV2SessionEntry {
            session: sd,
            delta: Some(IngestDeltaBase {
                base_message_count: 1,
                base_event_count: 0,
                base_msg_chain: chain_to_hex(advance_message_chain(
                    [0u8; 32],
                    std::slice::from_ref(&sm1),
                )),
                base_ev_chain: chain_to_hex([0u8; 32]),
                expected_msg_chain: chain_to_hex(advance_message_chain([0u8; 32], &[sm1, sm2])),
                expected_ev_chain: chain_to_hex([0u8; 32]),
            }),
            replace_base: None,
        }],
    )
    .await;
    assert!(r_corrupt.needs_full_resync.contains(&s2_id.to_string()));

    let seq_before_title: i64 = db
        .query_one("SELECT merged_pr_seq FROM projects WHERE id = $1", &[&pid])
        .await
        .unwrap()
        .get(0);
    db.execute(
        "UPDATE project_pull_requests SET title = 'Edited Title', updated_at_ms = $2
         WHERE project_id = $1 AND pr_number = 10",
        &[&pid, &now],
    )
    .await
    .unwrap();
    let seq_after_title: i64 = db
        .query_one("SELECT merged_pr_seq FROM projects WHERE id = $1", &[&pid])
        .await
        .unwrap()
        .get(0);
    assert_eq!(seq_after_title, seq_before_title);

    let in_seq_before: i64 = db
        .query_one(
            "SELECT lineage_input_seq FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid, &s2_id],
        )
        .await
        .unwrap()
        .get(0);
    db.execute(
        "INSERT INTO session_lineage_links (
            project_id, session_id, pr_number, confidence_tier, confidence_score,
            matched_signals, matched_files, updated_at_ms
         ) VALUES ($1, $2, 10, 'exact_sha', 98, ARRAY['exact_sha'], ARRAY['src/other.rs'], $3)",
        &[&pid, &s2_id, &now],
    )
    .await
    .unwrap();
    let in_seq_after: i64 = db
        .query_one(
            "SELECT lineage_input_seq FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid, &s2_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(in_seq_after > in_seq_before);
}

#[tokio::test]
async fn reused_branch_push_and_out_of_order_open_webhook_guards() {
    let Some((url, pool, owner_token, tid)) = setup_r12("r12wh").await else {
        return;
    };
    let repo = "github.com/acme/r12-wh";
    enable_repo(&url, &owner_token, repo).await;
    let dev_token = invite_dev(&url, &owner_token, "dev@r12wh.test").await;
    let secret = "whsec_r12_test";
    let (st, txt) = post_json(
        format!("{url}/v1/admin/tenant/forge"),
        Some(owner_token),
        json!({ "webhook_secret": secret }),
    )
    .await;
    assert_eq!(st, 200, "set forge failed: {txt}");

    post_webhook(
        &url,
        &tid,
        secret,
        "pull_request",
        "del-pr5-merge",
        json!({
            "action": "closed",
            "repository": { "full_name": "acme/r12-wh", "default_branch": "main" },
            "pull_request": {
                "number": 5,
                "title": "Merged PR 5",
                "state": "closed",
                "merged": true,
                "head": { "ref": "feat/reuse", "sha": "5".repeat(40) },
                "base": { "ref": "main", "sha": "0".repeat(40) },
                "merge_commit_sha": "6".repeat(40),
                "created_at": "2026-10-01T10:00:00Z",
                "updated_at": "2026-10-01T12:00:00Z",
                "merged_at": "2026-10-01T12:00:00Z",
                "changed_files_paths": ["src/old.rs"]
            }
        }),
    )
    .await;
    post_webhook(
        &url,
        &tid,
        secret,
        "pull_request",
        "del-pr5-stale-open",
        json!({
            "action": "opened",
            "repository": { "full_name": "acme/r12-wh", "default_branch": "main" },
            "pull_request": {
                "number": 5,
                "title": "Stale Open Title",
                "state": "open",
                "merged": false,
                "head": { "ref": "feat/reuse", "sha": "4".repeat(40) },
                "base": { "ref": "dev", "sha": "0".repeat(40) },
                "created_at": "2026-10-01T10:00:00Z",
                "updated_at": "2026-10-01T10:05:00Z",
                "changed_files_paths": ["src/abandoned.rs"]
            }
        }),
    )
    .await;
    post_webhook(
        &url,
        &tid,
        secret,
        "push",
        "del-reuse-push",
        json!({
            "ref": "refs/heads/feat/reuse",
            "repository": { "full_name": "acme/r12-wh", "default_branch": "main" },
            "commits": [{
                "id": "d".repeat(40),
                "message": "new work on reused branch",
                "timestamp": "2026-12-10T10:00:00Z",
                "added": ["src/new.rs"],
                "modified": ["src/old.rs"],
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
    let pr5_row = db
        .query_one(
            "SELECT state, is_default_branch, base_branch, touched_files
             FROM project_pull_requests WHERE project_id = $1 AND pr_number = 5",
            &[&pid],
        )
        .await
        .unwrap();
    assert_eq!(pr5_row.get::<_, String>(0), "merged");
    assert!(pr5_row.get::<_, bool>(1));
    assert_eq!(pr5_row.get::<_, String>(2), "main");
    let pr5_files: Vec<String> = pr5_row.get(3);
    assert!(!pr5_files.contains(&"src/new.rs".to_string()));
    assert!(!pr5_files.contains(&"src/abandoned.rs".to_string()));

    let now = now_ms();
    let reuse_sid = "s-r12-reuse-new";
    let mut s_reuse = make_sess(
        reuse_sid,
        "claude-code",
        repo,
        now - 10_000,
        "Reused Branch Work",
        Some("reused branch"),
        Some("feat/reuse"),
        Some(&"d".repeat(40)),
        vec![IngestEventPayload {
            seq: 1,
            kind: "file_edit".into(),
            target: Some("src/old.rs".into()),
            files: vec!["src/old.rs".into(), "src/new.rs".into()],
        }],
    );
    s_reuse.started_at = now - 20_000;
    assert_eq!(
        send_v2(&url, &dev_token, repo, vec![full_entry(s_reuse)])
            .await
            .accepted,
        1
    );
    let reuse_merged: bool = db
        .query_one(
            "SELECT is_merged_pr FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid, &reuse_sid],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!reuse_merged);
    let link_cnt: i64 = db
        .query_one(
            "SELECT COUNT(*) FROM session_lineage_links WHERE project_id = $1 AND session_id = $2",
            &[&pid, &reuse_sid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(link_cnt, 0);

    let old_sid = "s-r12-merged-pr5";
    let mut s_old = make_sess(
        old_sid,
        "claude-code",
        repo,
        1_790_848_900_000,
        "Original PR 5 Work",
        Some("pr5 work"),
        Some("feat/reuse"),
        Some(&"5".repeat(40)),
        vec![file_ev(1, "src/old.rs")],
    );
    s_old.started_at = 1_790_848_800_000;
    assert_eq!(
        send_v2(&url, &dev_token, repo, vec![full_entry(s_old)])
            .await
            .accepted,
        1
    );
    let eight_days_ago = now - 8 * 86_400_000;
    db.execute(
        "UPDATE sessions SET ingested_at_ms = $3 WHERE project_id = $1 AND session_id = $2",
        &[&pid, &old_sid, &eight_days_ago],
    )
    .await
    .unwrap();
    let (st, txt) = post_json(
        format!("{url}/v1/query"),
        Some(dev_token),
        TeamQueryRequest::RetractSession {
            session_id: old_sid.into(),
        },
    )
    .await;
    assert_eq!(st, 200, "retract failed: {txt}");
    let rstate: String = db
        .query_one(
            "SELECT retract_state FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid, &old_sid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(rstate, "pending_maintainer_delete");
}
