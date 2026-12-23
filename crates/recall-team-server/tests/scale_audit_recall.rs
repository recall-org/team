mod scale_support;

use std::collections::BTreeSet;
use std::io::Write;
use std::sync::Arc;

use flate2::Compression;
use flate2::write::GzEncoder;
use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::DbPool;
use scale_support::{
    create_group, enable_repo, get_text, ingest, make_sess, post_json, query_ids, spawn_replica,
    test_db_url,
};
use team_proto::api::{
    ApiErrorBody, AuditLogsResponse, IngestBatchRequest, IngestEventPayload, IngestSessionPayload,
};
use team_proto::federation::{TeamMessage, TeamQueryRequest, TeamQueryResponse};

async fn post_gzip(url: String, token: Option<String>, raw_body: Vec<u8>) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&raw_body).unwrap();
        let gz = enc.finish().unwrap();
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut req = agent
            .post(&url)
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "gzip");
        if let Some(t) = token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        let mut resp = req.send(&gz[..]).unwrap();
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap();
        (status, text)
    })
    .await
    .unwrap()
}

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
async fn keyset_recall_corrupt_skip_summary_verify_and_source_consistency() {
    let Some((url, pool, token, _tenant_id)) = setup_server("search").await else {
        return;
    };
    let repo = "github.com/acme/search-fixes";
    enable_repo(&url, &token, repo).await;
    let now = now_ms();

    let mut batch = Vec::new();
    for i in 0..120i64 {
        let mut s = make_sess(
            &format!("fp-{i:03}"),
            "claude",
            repo,
            now - i * 1_000,
            &format!("False Positive {i}"),
            None,
            None,
            None,
            Vec::new(),
        );
        s.messages = vec![
            TeamMessage {
                seq: 1,
                role: "user".into(),
                content: "only alpha_keyset_term in message one".into(),
                timestamp: Some(now - i * 1_000),
            },
            TeamMessage {
                seq: 2,
                role: "assistant".into(),
                content: "only beta_keyset_term in message two".into(),
                timestamp: Some(now - i * 1_000 + 1),
            },
        ];
        batch.push(s);
        if batch.len() == 25 {
            ingest(&url, &token, repo, std::mem::take(&mut batch)).await;
        }
    }
    if !batch.is_empty() {
        ingest(&url, &token, repo, batch).await;
    }

    let target = make_sess(
        "true-hit-121",
        "claude",
        repo,
        now - 130_000,
        "True Match 121",
        Some("both alpha_keyset_term and beta_keyset_term in the same message"),
        None,
        None,
        Vec::new(),
    );
    let mut long_summary_sess = make_sess(
        "long-summary-sess",
        "claude",
        repo,
        now - 140_000,
        "Summary Check",
        Some("ordinary body text"),
        None,
        None,
        Vec::new(),
    );
    long_summary_sess.summary = Some(format!(
        "{} deep_summary_marker_991",
        "padding_word ".repeat(35)
    ));
    ingest(&url, &token, repo, vec![target, long_summary_sess]).await;

    let msg_hits = query_ids(
        &url,
        &token,
        TeamQueryRequest::SearchMessages {
            query: "alpha_keyset_term beta_keyset_term".into(),
            session_id: None,
            limit: Some(25),
        },
    )
    .await;
    assert_eq!(msg_hits, vec!["true-hit-121".to_string()]);

    {
        let db = pool.get().await.unwrap();
        db.execute(
            "UPDATE sessions SET encrypted_messages = decode('02deadbeef', 'hex') WHERE session_id = 'fp-000'",
            &[],
        )
        .await
        .unwrap();
    }
    let msg_hits_after_corrupt = query_ids(
        &url,
        &token,
        TeamQueryRequest::SearchMessages {
            query: "alpha_keyset_term beta_keyset_term".into(),
            session_id: None,
            limit: Some(25),
        },
    )
    .await;
    assert_eq!(msg_hits_after_corrupt, vec!["true-hit-121".to_string()]);

    let sess_hits_after_corrupt = query_ids(
        &url,
        &token,
        TeamQueryRequest::SearchSessions {
            query: "alpha_keyset_term beta_keyset_term".into(),
            source: None,
            repo_remote: Some(repo.into()),
            limit: Some(5),
        },
    )
    .await;
    assert!(!sess_hits_after_corrupt.is_empty());
    assert!(!sess_hits_after_corrupt.contains(&"fp-000".to_string()));

    let summary_hits = query_ids(
        &url,
        &token,
        TeamQueryRequest::SearchSessions {
            query: "deep_summary_marker_991".into(),
            source: None,
            repo_remote: Some(repo.into()),
            limit: Some(5),
        },
    )
    .await;
    assert_eq!(summary_hits, vec!["long-summary-sess".to_string()]);

    let mut changed_src = make_sess(
        "long-summary-sess",
        "codex",
        repo,
        now + 5_000,
        "Summary Check Updated",
        Some("ordinary body text"),
        None,
        None,
        Vec::new(),
    );
    changed_src
        .messages
        .push(team_proto::federation::TeamMessage {
            seq: 2,
            role: "assistant".into(),
            content: "source_consistency_tok".into(),
            timestamp: Some(now + 5_000),
        });
    ingest(&url, &token, repo, vec![changed_src]).await;

    let claude_hits = query_ids(
        &url,
        &token,
        TeamQueryRequest::SearchSessions {
            query: "source_consistency_tok".into(),
            source: Some("claude".into()),
            repo_remote: Some(repo.into()),
            limit: Some(5),
        },
    )
    .await;
    let codex_hits = query_ids(
        &url,
        &token,
        TeamQueryRequest::SearchSessions {
            query: "source_consistency_tok".into(),
            source: Some("codex".into()),
            repo_remote: Some(repo.into()),
            limit: Some(5),
        },
    )
    .await;
    assert_eq!(claude_hits, vec!["long-summary-sess".to_string()]);
    assert!(codex_hits.is_empty());
}

#[tokio::test]
async fn audit_logs_has_more_pagination_traverses_all_rows() {
    let Some((url, pool, token, tenant_id)) = setup_server("auditpg").await else {
        return;
    };
    let repo = "github.com/acme/audit-pg";
    enable_repo(&url, &token, repo).await;
    let now = now_ms();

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
        db.execute(
            "INSERT INTO read_audit_logs (
                tenant_id, project_id, session_id, viewer_user_id,
                viewer_email, viewer_role, surface, viewed_at_ms
             )
             SELECT $1, $2, 'aud-' || g::text, 'u1', 'owner@audit.test', 'owner', 'web', $3::BIGINT + g::BIGINT
             FROM generate_series(1, 1050) AS g",
            &[&tenant_id, &pid, &now],
        )
        .await
        .unwrap();
    }

    let mut pages = Vec::new();
    let mut cursor: Option<i64> = None;
    loop {
        let path = match cursor {
            Some(id) => format!("{url}/v1/admin/audit-logs?limit=500&before_id={id}"),
            None => format!("{url}/v1/admin/audit-logs?limit=500"),
        };
        let (st, txt) = get_text(path, Some(token.clone())).await;
        assert_eq!(st, 200, "audit logs page failed: {txt}");
        let page: AuditLogsResponse = serde_json::from_str(&txt).unwrap();
        pages.push(page.entries);
        if !page.has_more {
            assert_eq!(page.next_before_id, None);
            break;
        }
        assert!(page.next_before_id.is_some());
        cursor = page.next_before_id;
    }
    assert_eq!(pages.len(), 3);
    pages.reverse();
    let all_ids: BTreeSet<i64> = pages.into_iter().flatten().map(|e| e.id).collect();
    assert_eq!(all_ids.len(), 1050);
}

#[tokio::test]
async fn zero_loss_large_gzip_session_roundtrip_and_zip_bomb_guard() {
    let Some((url, _pool, token, _tenant_id)) = setup_server("zeroloss").await else {
        return;
    };
    let repo = "github.com/acme/zero-loss";
    enable_repo(&url, &token, repo).await;
    let now = now_ms();

    let huge_msg = format!(
        "{} mid_msg_zero_loss_marker_771 中文校验🚀 {}",
        "segment_alpha ".repeat(4_500),
        "segment_omega ".repeat(4_500)
    );
    assert!(huge_msg.len() > 120 * 1024);

    let mut messages: Vec<TeamMessage> = (1..=280u32)
        .map(|seq| {
            let content = if seq == 10 {
                huge_msg.clone()
            } else if seq == 120 {
                format!(
                    "turn 120 mid_turn_zero_loss_marker_882 {}",
                    "x".repeat(40_000)
                )
            } else {
                format!("turn {seq} {}", "payload_block_".repeat(3_000))
            };
            TeamMessage {
                seq,
                role: if seq % 2 == 1 { "user" } else { "assistant" }.into(),
                content,
                timestamp: Some(now + seq as i64),
            }
        })
        .collect();

    let many_files: Vec<String> = (0..100)
        .map(|i| format!("src/mod_{i:03}/handler.rs"))
        .collect();
    let events = vec![
        IngestEventPayload {
            seq: 1,
            kind: "command_exec".into(),
            target: Some(format!("cargo test {}", "arg_".repeat(2_600))),
            files: Vec::new(),
        },
        IngestEventPayload {
            seq: 2,
            kind: "file_edit".into(),
            target: Some("src/mod_000/handler.rs".into()),
            files: many_files,
        },
    ];

    let session_v1 = IngestSessionPayload {
        session_id: "sess-zero-loss-9mb".into(),
        source: "codex".into(),
        source_id: "zl-1".into(),
        title: "Zero Loss Giant Session".into(),
        summary: Some("full lossless transcript past 9 MiB".into()),
        repo_remote: Some(repo.into()),
        started_at: now,
        updated_at: Some(now + 240),
        git_branch: Some("feat/zero-loss".into()),
        head_commit: None,
        local_only: false,
        is_merged_pr: false,
        outcome_badge: None,
        web_url: None,
        messages: messages.clone(),
        events: events.clone(),
    };
    let raw_v1 = serde_json::to_vec(&IngestBatchRequest {
        repo_remote: repo.into(),
        sessions: vec![session_v1],
    })
    .unwrap();
    assert!(raw_v1.len() > 11 * 1024 * 1024);

    let (st_v1, txt_v1) = post_gzip(
        format!("{url}/v1/sessions/ingest"),
        Some(token.clone()),
        raw_v1,
    )
    .await;
    assert_eq!(st_v1, 200, "gzip ingest v1 failed: {txt_v1}");

    for seq in 281..=285u32 {
        messages.push(TeamMessage {
            seq,
            role: "assistant".into(),
            content: format!("growth_turn_{seq} growth_marker_zero_loss_993"),
            timestamp: Some(now + seq as i64),
        });
    }
    let session_v2 = IngestSessionPayload {
        session_id: "sess-zero-loss-9mb".into(),
        source: "codex".into(),
        source_id: "zl-1".into(),
        title: "Zero Loss Giant Session".into(),
        summary: Some("full lossless transcript past 9 MiB".into()),
        repo_remote: Some(repo.into()),
        started_at: now,
        updated_at: Some(now + 500),
        git_branch: Some("feat/zero-loss".into()),
        head_commit: None,
        local_only: false,
        is_merged_pr: false,
        outcome_badge: None,
        web_url: None,
        messages: messages.clone(),
        events,
    };
    let raw_v2 = serde_json::to_vec(&IngestBatchRequest {
        repo_remote: repo.into(),
        sessions: vec![session_v2],
    })
    .unwrap();
    let (st_v2, txt_v2) = post_gzip(
        format!("{url}/v1/sessions/ingest"),
        Some(token.clone()),
        raw_v2,
    )
    .await;
    assert_eq!(st_v2, 200, "gzip ingest v2 failed: {txt_v2}");

    let (st_get, txt_get) = post_json(
        format!("{url}/v1/query"),
        Some(token.clone()),
        TeamQueryRequest::GetSession {
            session_id: "sess-zero-loss-9mb".into(),
        },
    )
    .await;
    assert_eq!(st_get, 200, "get_session failed: {txt_get}");
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&txt_get).unwrap() else {
        panic!("expected hits: {txt_get}");
    };
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].messages, messages);

    for (marker, expected_count) in [
        ("mid_msg_zero_loss_marker_771", 1usize),
        ("mid_turn_zero_loss_marker_882", 1usize),
        ("growth_marker_zero_loss_993", 5usize),
    ] {
        let found = query_ids(
            &url,
            &token,
            TeamQueryRequest::SearchMessages {
                query: marker.into(),
                session_id: None,
                limit: Some(10),
            },
        )
        .await;
        assert_eq!(
            found,
            vec!["sess-zero-loss-9mb".to_string(); expected_count],
            "unexpected hit count for {marker}"
        );
    }

    let file_hits = query_ids(
        &url,
        &token,
        TeamQueryRequest::FileHistory {
            path: "src/mod_095/handler.rs".into(),
            repo_remote: Some(repo.into()),
            limit: Some(10),
        },
    )
    .await;
    assert_eq!(file_hits, vec!["sess-zero-loss-9mb".to_string()]);

    let (unauth_st, _) = tokio::task::spawn_blocking({
        let target = format!("{url}/v1/sessions/ingest");
        move || {
            let agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .new_agent();
            let mut resp = agent
                .post(&target)
                .header("Content-Type", "application/json")
                .header("Content-Encoding", "gzip")
                .send(&b"corrupt_not_gzip_bytes"[..])
                .unwrap();
            (
                resp.status().as_u16(),
                resp.body_mut().read_to_string().unwrap(),
            )
        }
    })
    .await
    .unwrap();
    assert_eq!(unauth_st, 401);

    let (bad_enc_st, bad_enc_txt) = tokio::task::spawn_blocking({
        let target = format!("{url}/v1/sessions/ingest");
        let t = token.clone();
        move || {
            let agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .new_agent();
            let mut resp = agent
                .post(&target)
                .header("Authorization", &format!("Bearer {t}"))
                .header("Content-Type", "application/json")
                .header("Content-Encoding", "br")
                .send(&b"{}"[..])
                .unwrap();
            (
                resp.status().as_u16(),
                resp.body_mut().read_to_string().unwrap(),
            )
        }
    })
    .await
    .unwrap();
    assert_eq!(bad_enc_st, 415, "expected 415: {bad_enc_txt}");
    let bad_enc_err: ApiErrorBody = serde_json::from_str(&bad_enc_txt).unwrap();
    assert_eq!(bad_enc_err.code, "unsupported_encoding");

    let (bad_gz_st, bad_gz_txt) = tokio::task::spawn_blocking({
        let target = format!("{url}/v1/sessions/ingest");
        let t = token.clone();
        move || {
            let agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .new_agent();
            let mut resp = agent
                .post(&target)
                .header("Authorization", &format!("Bearer {t}"))
                .header("Content-Type", "application/json")
                .header("Content-Encoding", "gzip")
                .send(&b"corrupt_not_gzip_bytes"[..])
                .unwrap();
            (
                resp.status().as_u16(),
                resp.body_mut().read_to_string().unwrap(),
            )
        }
    })
    .await
    .unwrap();
    assert_eq!(bad_gz_st, 400, "expected 400: {bad_gz_txt}");
    let bad_gz_err: ApiErrorBody = serde_json::from_str(&bad_gz_txt).unwrap();
    assert_eq!(bad_gz_err.code, "invalid_gzip");

    let (bomb_st, bomb_txt) = post_gzip(
        format!("{url}/v1/sessions/ingest"),
        Some(token),
        vec![0u8; 130 * 1024 * 1024],
    )
    .await;
    assert_eq!(bomb_st, 413, "expected 413 for zip bomb: {bomb_txt}");
    let bomb_err: ApiErrorBody = serde_json::from_str(&bomb_txt).unwrap();
    assert_eq!(bomb_err.code, "payload_too_large");
}
