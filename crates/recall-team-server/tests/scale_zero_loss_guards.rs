mod scale_support;

use std::sync::Arc;

use hmac::{Hmac, Mac};
use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{
    LocalEnvelopeKms, encrypt_blob, generate_random_32, now_ms, session_aad,
};
use recall_team_server::db::DbPool;
use recall_team_server::ingest::EncryptedHeader;
use recall_team_server::kms::KmsProvider;
use scale_support::{
    create_group, enable_repo, file_ev, ingest, make_sess, post_json, query_ids,
    seed_pr_and_commit, spawn_replica, test_db_url,
};
use serde_json::json;
use sha2::Sha256;
use team_proto::api::{IngestSessionPayload, WebTicketResponse};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};

async fn setup_server(
    prefix: &str,
) -> Option<(String, DbPool, Arc<LocalEnvelopeKms>, String, String)> {
    let db_url = test_db_url()?;
    let schema = format!(
        "t_{prefix}_{}",
        uuid::Uuid::new_v4().simple().to_string().get(..10).unwrap()
    );
    let pool = DbPool::connect(&db_url, Some(&schema), 32).await.unwrap();
    let owner = provision_owner_db(&pool.get().await.unwrap(), "GuardOrg", "owner@guard.test")
        .await
        .unwrap();
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let (url, _state) = spawn_replica(pool.clone(), Arc::clone(&kms), false).await;
    create_group(&url, &owner.admin_token, "github.com/acme").await;
    Some((url, pool, kms, owner.admin_token, owner.tenant_id))
}

fn make_counted_sess(repo: &str, sid: &str, ts: i64, count: u32) -> IngestSessionPayload {
    let mut s = make_sess(
        sid,
        "codex",
        repo,
        ts,
        "Monotonic",
        None,
        None,
        None,
        Vec::new(),
    );
    s.messages = (1..=count)
        .map(|seq| TeamMessage {
            seq,
            role: "user".into(),
            content: format!("msg_{seq}"),
            timestamp: Some(seq as i64),
        })
        .collect();
    s
}

#[tokio::test]
async fn stale_snapshot_never_overwrites_newer_or_larger_tied_session() {
    let Some((url, pool, kms, token, tenant_id)) = setup_server("mono").await else {
        return;
    };
    let repo = "github.com/acme/monotonic";
    enable_repo(&url, &token, repo).await;
    let now = now_ms();

    ingest(
        &url,
        &token,
        repo,
        vec![make_counted_sess(repo, "s-mono", now + 2_000, 5)],
    )
    .await;
    ingest(
        &url,
        &token,
        repo,
        vec![make_counted_sess(repo, "s-mono", now + 1_000, 2)],
    )
    .await;
    ingest(
        &url,
        &token,
        repo,
        vec![make_counted_sess(repo, "s-mono", now + 2_000, 3)],
    )
    .await;

    let (st, txt) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::GetSession {
            session_id: "s-mono".into(),
        },
    )
    .await;
    assert_eq!(st, 200, "get_session failed: {txt}");
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&txt).unwrap() else {
        panic!("expected hits: {txt}");
    };
    assert_eq!(hits[0].messages.len(), 5);

    let mut full_with_events = make_counted_sess(repo, "s-mono", now + 3_000, 6);
    full_with_events.events = vec![
        file_ev(1, "src/leg_1.rs"),
        file_ev(2, "src/leg_2.rs"),
        file_ev(3, "src/leg_3.rs"),
    ];
    ingest(
        &url,
        &token,
        repo,
        vec![
            full_with_events,
            make_counted_sess(repo, "s-mono", now + 1_500, 2),
        ],
    )
    .await;
    let (st2, txt2) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::GetSession {
            session_id: "s-mono".into(),
        },
    )
    .await;
    assert_eq!(st2, 200, "get_session failed: {txt2}");
    let TeamQueryResponse::Hits { hits: hits2 } = serde_json::from_str(&txt2).unwrap() else {
        panic!("expected hits: {txt2}");
    };
    assert_eq!(hits2[0].messages.len(), 6);

    {
        let db = pool.get().await.unwrap();
        let row = db
            .query_one(
                "SELECT id, wrapped_dek FROM projects WHERE canonical_remote = $1",
                &[&repo],
            )
            .await
            .unwrap();
        let pid: String = row.get(0);
        let wrapped_dek: Vec<u8> = row.get(1);
        let dek = kms.unwrap_dek(&wrapped_dek).unwrap();
        let legacy_hdr = serde_json::to_vec(&EncryptedHeader {
            title: "Monotonic".into(),
            excerpt: Some("legacy header without event_count".into()),
            summary: None,
            last_reply_excerpt: None,
            message_count: Some(6),
            event_count: None,
            ..Default::default()
        })
        .unwrap();
        let enc_legacy_hdr = encrypt_blob(
            &dek,
            &session_aad(&tenant_id, &pid, "s-mono", "header"),
            &legacy_hdr,
        )
        .unwrap();
        db.execute(
            "UPDATE sessions SET encrypted_header = $1 WHERE project_id = $2 AND session_id = 's-mono'",
            &[&enc_legacy_hdr, &pid],
        )
        .await
        .unwrap();
    }

    let mut tied_fewer_events = make_counted_sess(repo, "s-mono", now + 3_000, 6);
    tied_fewer_events.events = vec![file_ev(1, "src/leg_1.rs")];
    ingest(&url, &token, repo, vec![tied_fewer_events]).await;

    let ev_hits = query_ids(
        &url,
        &token,
        TeamQueryRequest::FileHistory {
            path: "src/leg_3.rs".into(),
            repo_remote: Some(repo.into()),
            limit: Some(10),
        },
    )
    .await;
    assert_eq!(ev_hits, vec!["s-mono".to_string()]);
}

#[tokio::test]
async fn cross_project_search_fair_quota_prevents_noisy_project_starvation() {
    let Some((url, pool, _kms, token, _tenant_id)) = setup_server("fairq").await else {
        return;
    };
    let repo_noisy = "github.com/acme/noisy-proj";
    let repo_target = "github.com/acme/target-proj";
    enable_repo(&url, &token, repo_noisy).await;
    enable_repo(&url, &token, repo_target).await;
    let now = now_ms();

    let mut batch = Vec::with_capacity(25);
    for i in 0..550i64 {
        let mut s = make_sess(
            &format!("noisy-{i:04}"),
            "codex",
            repo_noisy,
            now - i * 1_000,
            "Noisy FP",
            None,
            None,
            None,
            Vec::new(),
        );
        s.messages = if i == 530 {
            vec![TeamMessage {
                seq: 1,
                role: "user".into(),
                content: "deep_reclaim_530 has both term_fair_alpha and term_fair_beta together"
                    .into(),
                timestamp: Some(now - i * 1_000),
            }]
        } else {
            vec![
                TeamMessage {
                    seq: 1,
                    role: "user".into(),
                    content: "only term_fair_alpha here".into(),
                    timestamp: Some(now - i * 1_000),
                },
                TeamMessage {
                    seq: 2,
                    role: "assistant".into(),
                    content: "only term_fair_beta here".into(),
                    timestamp: Some(now - i * 1_000 + 1),
                },
            ]
        };
        batch.push(s);
        if batch.len() == 25 {
            ingest(&url, &token, repo_noisy, std::mem::take(&mut batch)).await;
        }
    }
    if !batch.is_empty() {
        ingest(&url, &token, repo_noisy, batch).await;
    }

    ingest(
        &url,
        &token,
        repo_target,
        vec![make_sess(
            "target-true-hit",
            "codex",
            repo_target,
            now - 95 * 86_400_000,
            "Target True Match",
            Some("both term_fair_alpha and term_fair_beta in one message"),
            None,
            None,
            Vec::new(),
        )],
    )
    .await;

    let fair_limit_one = query_ids(
        &url,
        &token,
        TeamQueryRequest::SearchMessages {
            query: "term_fair_alpha term_fair_beta".into(),
            session_id: None,
            limit: Some(1),
        },
    )
    .await;
    assert_eq!(fair_limit_one, vec!["target-true-hit".to_string()]);

    let reclaimed_hits = query_ids(
        &url,
        &token,
        TeamQueryRequest::SearchMessages {
            query: "term_fair_alpha term_fair_beta".into(),
            session_id: None,
            limit: Some(10),
        },
    )
    .await;
    assert_eq!(
        reclaimed_hits,
        vec!["noisy-0530".to_string(), "target-true-hit".to_string()]
    );

    {
        let db = pool.get().await.unwrap();
        let noisy_pid: String = db
            .query_one(
                "SELECT id FROM projects WHERE canonical_remote = $1",
                &[&repo_noisy],
            )
            .await
            .unwrap()
            .get(0);
        db.execute(
            "UPDATE sessions SET encrypted_messages = $1 WHERE project_id = $2 AND session_id != 'noisy-0530'",
            &[&b"corrupt".as_slice(), &noisy_pid],
        )
        .await
        .unwrap();
    }

    let sess_fair_limit_one = query_ids(
        &url,
        &token,
        TeamQueryRequest::SearchSessions {
            query: "term_fair_alpha term_fair_beta".into(),
            repo_remote: None,
            source: None,
            limit: Some(1),
        },
    )
    .await;
    assert_eq!(sess_fair_limit_one, vec!["target-true-hit".to_string()]);

    let sess_reclaimed_hits = query_ids(
        &url,
        &token,
        TeamQueryRequest::SearchSessions {
            query: "term_fair_alpha term_fair_beta".into(),
            repo_remote: None,
            source: None,
            limit: Some(10),
        },
    )
    .await;
    assert_eq!(
        sess_reclaimed_hits,
        vec!["noisy-0530".to_string(), "target-true-hit".to_string()]
    );
}

#[tokio::test]
async fn webhook_refreshes_all_existing_pr_links_past_five_hundred() {
    let Some((url, pool, _kms, token, tenant_id)) = setup_server("wh520").await else {
        return;
    };
    let repo = "github.com/acme/pr-520";
    enable_repo(&url, &token, repo).await;
    let now = now_ms();

    let (st, txt) = post_json(
        format!("{url}/v1/admin/tenant/forge"),
        Some(token.clone()),
        json!({ "webhook_secret": "whsec_520_test" }),
    )
    .await;
    assert_eq!(st, 200, "set forge failed: {txt}");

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
            88,
            "feat/pr-88",
            "8888888111111111111111111111111111111111",
            &["src/big.rs".into()],
            now - 300_000,
            now - 60_000,
        )
        .await;
        db.execute(
            "UPDATE project_pull_requests SET state = 'open', merged_at_ms = NULL, merge_commit_sha = NULL WHERE project_id = $1 AND pr_number = 88",
            &[&pid],
        )
        .await
        .unwrap();
    }

    let mut batch = Vec::with_capacity(50);
    for i in 0..2_050i64 {
        batch.push(make_sess(
            &format!("pr88-sess-{i:04}"),
            "codex",
            repo,
            now - 120_000 + i * 10,
            "PR 88 Work",
            Some("work on pr 88"),
            Some("feat/pr-88"),
            Some("8888888111111111111111111111111111111111"),
            Vec::new(),
        ));
        if batch.len() == 50 {
            ingest(&url, &token, repo, std::mem::take(&mut batch)).await;
        }
    }
    if !batch.is_empty() {
        ingest(&url, &token, repo, batch).await;
    }

    let linked_before: i64 = {
        let db = pool.get().await.unwrap();
        db.batch_execute("ANALYZE sessions").await.unwrap();
        db.query_one(
            "SELECT COUNT(*) FROM session_lineage_links WHERE project_id = $1 AND pr_number = 88",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0)
    };
    assert_eq!(linked_before, 2_050);

    let wh_body = serde_json::to_vec(&json!({
        "action": "closed",
        "repository": { "html_url": "https://github.com/acme/pr-520", "default_branch": "main" },
        "pull_request": {
            "number": 88,
            "title": "PR 88",
            "state": "closed",
            "merged": true,
            "html_url": "https://github.com/acme/pr-520/pull/88",
            "created_at": "2026-12-14T00:00:00Z",
            "updated_at": "2026-12-15T00:00:00Z",
            "merged_at": "2026-12-15T00:00:00Z",
            "merge_commit_sha": "9999999111111111111111111111111111111111",
            "head": { "ref": "feat/pr-88", "sha": "8888888111111111111111111111111111111111" },
            "base": { "ref": "main", "sha": "0000000111111111111111111111111111111111" }
        }
    }))
    .unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(b"whsec_520_test").unwrap();
    mac.update(&wh_body);
    let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));

    let wh_url = format!("{url}/v1/webhooks/github/{tenant_id}");
    let (wh_st, wh_txt) = tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut resp = agent
            .post(&wh_url)
            .header("Content-Type", "application/json")
            .header("X-GitHub-Event", "pull_request")
            .header("X-GitHub-Delivery", "deliv-pr-88-520")
            .header("X-Hub-Signature-256", &sig)
            .send(&wh_body[..])
            .unwrap();
        (
            resp.status().as_u16(),
            resp.body_mut().read_to_string().unwrap(),
        )
    })
    .await
    .unwrap();
    assert_eq!(wh_st, 200, "webhook failed: {wh_txt}");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let pending: i64 = {
            let db = pool.get().await.unwrap();
            db.query_one(
                "SELECT COUNT(*) FROM webhook_lineage_jobs WHERE project_id = $1",
                &[&pid],
            )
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
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let merged_after: i64 = {
        let db = pool.get().await.unwrap();
        db.query_one(
            "SELECT COUNT(*) FROM sessions WHERE project_id = $1 AND is_merged_pr = TRUE AND outcome_badge = 'Merged in PR #88'",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0)
    };
    assert_eq!(merged_after, 2_050);
}

#[tokio::test]
async fn web_dashboard_last_activity_updates_when_newest_session_retracted() {
    let Some((url, pool, _kms, token, _tenant_id)) = setup_server("webts").await else {
        return;
    };
    let repo = "github.com/acme/web-activity";
    enable_repo(&url, &token, repo).await;
    let ts_old = 1_760_000_000_000i64;
    let ts_new = ts_old + 86_400_000;

    let same_shard_new_id: String = {
        let db = pool.get().await.unwrap();
        let candidates: Vec<String> = (0..500).map(|i| format!("act-new-{i}")).collect();
        db.query_one(
            "SELECT sid FROM UNNEST($1::TEXT[]) AS u(sid)
             WHERE (abs(hashtext(sid)::BIGINT) % 64) = (abs(hashtext('act-old')::BIGINT) % 64)
             LIMIT 1",
            &[&candidates],
        )
        .await
        .unwrap()
        .get(0)
    };

    ingest(
        &url,
        &token,
        repo,
        vec![
            make_sess(
                "act-old",
                "codex",
                repo,
                ts_old,
                "Old",
                Some("old"),
                None,
                None,
                Vec::new(),
            ),
            make_sess(
                &same_shard_new_id,
                "codex",
                repo,
                ts_new,
                "New",
                Some("new"),
                None,
                None,
                Vec::new(),
            ),
        ],
    )
    .await;

    let (r_st, r_txt) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::RetractSession {
            session_id: same_shard_new_id,
        },
    )
    .await;
    assert_eq!(r_st, 200, "retract failed: {r_txt}");

    let (t_st, t_txt) =
        post_json(format!("{url}/v1/auth/web-ticket"), Some(token), json!({})).await;
    assert_eq!(t_st, 200, "web ticket failed: {t_txt}");
    let ticket: WebTicketResponse = serde_json::from_str(&t_txt).unwrap();
    let raw_ticket = ticket
        .login_url
        .split("?t=")
        .nth(1)
        .expect("ticket query parameter")
        .to_string();
    let session_ticket_url = format!("{url}/v1/auth/session/ticket");
    let dashboard_url = format!("{url}/v1/dashboard");

    let dashboard: team_proto::api::DashboardResponse = tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .new_agent();
        let login_resp = agent
            .post(&session_ticket_url)
            .send_json(json!({ "ticket": raw_ticket }))
            .unwrap();
        assert_eq!(login_resp.status().as_u16(), 200);
        let cookie = login_resp
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let mut page_resp = agent
            .get(&dashboard_url)
            .header("Cookie", &cookie)
            .call()
            .unwrap();
        assert_eq!(page_resp.status().as_u16(), 200);
        let body = page_resp.body_mut().read_to_string().unwrap();
        serde_json::from_str(&body).unwrap()
    })
    .await
    .unwrap();

    let project = dashboard
        .projects
        .iter()
        .find(|p| p.canonical_remote == repo)
        .expect("dashboard project present");
    assert_eq!(project.last_activity_ms, Some(ts_old));
    assert_ne!(project.last_activity_ms, Some(ts_new));
}
