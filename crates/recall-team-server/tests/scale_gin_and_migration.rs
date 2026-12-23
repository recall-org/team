mod scale_support;

use std::collections::BTreeSet;
use std::sync::Arc;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms, session_aad};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, DbPool, connect_db_pool};
use recall_team_server::ingest::EncryptedHeader;
use recall_team_server::kms::KmsProvider;
use recall_team_server::lineage::correlate_project_lineage;
use scale_support::{
    LEGACY_SCHEMA_DDL, create_group, enable_repo, encrypt_v1_raw, file_ev, ingest, make_sess,
    query_ids, seed_pr_and_commit, spawn_replica, test_db_url,
};
use team_proto::api::IngestEventPayload;
use team_proto::federation::{TeamMessage, TeamQueryRequest};
use team_proto::tokenizer::{digest32_to_i64, hmac_blind_tokens, hmac_file_path_tokens};
use tokio_postgres::NoTls;
use uuid::Uuid;

#[tokio::test]
async fn legacy_db_upgrade_migrates_v1_blobs_and_high_bit_tokens_losslessly() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("mig_{}", Uuid::new_v4().simple());
    let (raw, conn) = tokio_postgres::connect(&db_url, NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    raw.batch_execute(&format!(
        "CREATE SCHEMA {schema}; SET search_path TO {schema}; {LEGACY_SCHEMA_DDL}"
    ))
    .await
    .unwrap();

    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let dek = generate_random_32();
    let wrapped_dek = kms.wrap_dek(&dek).unwrap();
    let now = now_ms();
    let owner = provision_owner_db(&raw, "Acme Leg", "owner@leg.io")
        .await
        .unwrap();
    let (gid, pid, repo) = (
        Uuid::new_v4().to_string(),
        Uuid::new_v4().to_string(),
        "github.com/acme/legacy-repo",
    );
    raw.execute(
        "INSERT INTO groups VALUES ($1, $2, 'github.com/acme', 'public', FALSE, $3)",
        &[&gid, &owner.tenant_id, &now],
    )
    .await
    .unwrap();
    raw.execute(
        "INSERT INTO projects (id, tenant_id, group_id, slug, canonical_remote, visibility, wrapped_dek, created_at_ms)
         VALUES ($1, $2, $3, 'legacy-repo', $4, 'public', $5, $6)",
        &[&pid, &owner.tenant_id, &gid, &repo, &wrapped_dek, &now],
    )
    .await
    .unwrap();

    let sid = "legacy-v1-session";
    let hdr = serde_json::to_vec(&EncryptedHeader {
        title: "Legacy V1".into(),
        excerpt: Some("legacy_v1_unique_token raw".into()),
        summary: None,
        last_reply_excerpt: None,
        message_count: Some(1),
        event_count: Some(1),
        ..Default::default()
    })
    .unwrap();
    let msgs = vec![TeamMessage {
        seq: 1,
        role: "user".into(),
        content: format!("legacy_v1_unique_token {}", "v1_pad ".repeat(40)),
        timestamp: Some(now),
    }];
    let evs = vec![file_ev(1, "src/legacy_upgrade.rs")];
    let enc_h = encrypt_v1_raw(
        &dek,
        &session_aad(&owner.tenant_id, &pid, sid, "header"),
        &hdr,
    );
    let enc_m = encrypt_v1_raw(
        &dek,
        &session_aad(&owner.tenant_id, &pid, sid, "messages"),
        &serde_json::to_vec(&msgs).unwrap(),
    );
    let enc_e = encrypt_v1_raw(
        &dek,
        &session_aad(&owner.tenant_id, &pid, sid, "events"),
        &serde_json::to_vec(&evs).unwrap(),
    );
    assert_eq!(enc_m[0], 1);
    raw.execute(
        "INSERT INTO sessions (
             session_id, project_id, tenant_id, author_user_id, author_label, source, source_id,
             started_at, updated_at, git_branch, head_commit, is_merged_pr, outcome_badge,
             web_url, retract_state, encrypted_header, encrypted_messages, encrypted_events,
             ingested_at_ms
         ) VALUES (
             $1, $2, $3, $4, 'owner@leg.io', 'codex', $1,
             $5, $5, 'main', NULL, FALSE, NULL,
             NULL, 'active', $6, $7, $8, $5
         )",
        &[
            &sid,
            &pid,
            &owner.tenant_id,
            &owner.user_id,
            &now,
            &enc_h,
            &enc_m,
            &enc_e,
        ],
    )
    .await
    .unwrap();

    let mut blind = hmac_blind_tokens(&dek, "Legacy V1 legacy_v1_unique_token");
    let mut high_80 = [0u8; 32];
    high_80[..8].copy_from_slice(&[0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
    let high_ff = [0xffu8; 32];
    blind.push(high_80);
    blind.push(high_ff);
    for t in &blind {
        raw.execute(
            "INSERT INTO session_blind_tokens VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            &[&pid, &t.as_slice(), &sid],
        )
        .await
        .unwrap();
    }
    for t in &hmac_file_path_tokens(&dek, "src/legacy_upgrade.rs") {
        raw.execute(
            "INSERT INTO session_file_tokens VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            &[&pid, &t.as_slice(), &sid],
        )
        .await
        .unwrap();
    }
    drop(raw);

    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    {
        let db = pool.get().await.unwrap();
        let tables: BTreeSet<String> = db
            .query(
                "SELECT tablename FROM pg_tables WHERE schemaname = $1",
                &[&schema],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        assert!(!tables.contains("session_blind_tokens"));
        assert!(!tables.contains("session_file_tokens"));
        let hashes: Vec<i64> = db
            .query_one(
                "SELECT blind_hashes FROM session_search_index WHERE project_id = $1 AND session_id = $2",
                &[&pid, &sid],
            )
            .await
            .unwrap()
            .get(0);
        assert!(hashes.contains(&digest32_to_i64(&high_80)) && digest32_to_i64(&high_80) < 0);
        assert!(hashes.contains(&digest32_to_i64(&high_ff)) && digest32_to_i64(&high_ff) == -1);
    }

    let (base_url, _) = spawn_replica(pool.clone(), kms, false).await;
    assert_eq!(
        query_ids(
            &base_url,
            &owner.admin_token,
            TeamQueryRequest::SearchSessions {
                query: "legacy_v1_unique_token".into(),
                source: None,
                repo_remote: None,
                limit: Some(5),
            }
        )
        .await,
        vec![sid]
    );
    assert_eq!(
        query_ids(
            &base_url,
            &owner.admin_token,
            TeamQueryRequest::FileHistory {
                path: "src/legacy_upgrade.rs".into(),
                repo_remote: None,
                limit: Some(5),
            }
        )
        .await,
        vec![sid]
    );

    let v2_sid = "new-v2-deflate-session";
    let v2_msg = format!("legacy_v1_unique_token {}", "deflate_payload ".repeat(40));
    ingest(
        &base_url,
        &owner.admin_token,
        repo,
        vec![make_sess(
            v2_sid,
            "codex",
            repo,
            now + 2_000,
            "New V2",
            Some(&v2_msg),
            Some("main"),
            None,
            vec![],
        )],
    )
    .await;
    let v2_blob: Vec<u8> = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT encrypted_messages FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid, &v2_sid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(v2_blob[0], 2);

    assert_eq!(
        query_ids(
            &base_url,
            &owner.admin_token,
            TeamQueryRequest::SearchSessions {
                query: "legacy_v1_unique_token".into(),
                source: None,
                repo_remote: None,
                limit: Some(10),
            }
        )
        .await,
        vec![v2_sid, sid]
    );
}

#[tokio::test]
async fn cross_project_lateral_search_source_filter_and_cold_window_recall() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("lat_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = provision_owner_db(&pool.get().await.unwrap(), "Acme Lat", "owner@lat.io")
        .await
        .unwrap();
    let (base_url, _) = spawn_replica(
        pool,
        Arc::new(LocalEnvelopeKms::new(generate_random_32())),
        false,
    )
    .await;
    create_group(&base_url, &owner.admin_token, "github.com/acme").await;

    let (now, day_ms) = (now_ms(), 86_400_000i64);
    for r in 0..50usize {
        let repo = format!("github.com/acme/repo-{r:02}");
        enable_repo(&base_url, &owner.admin_token, &repo).await;
        let ts = now - (50 - r as i64) * 10_000;
        ingest(
            &base_url,
            &owner.admin_token,
            &repo,
            vec![make_sess(
                &format!("r{r:02}-main"),
                "codex",
                &repo,
                ts,
                &format!("Repo {r} lateral_global_token"),
                Some(&format!("lateral_global_token msg {r}")),
                Some("main"),
                None,
                vec![file_ev(1, "shared/auth_guard.rs")],
            )],
        )
        .await;
    }

    let repo0 = "github.com/acme/repo-00";
    let mut batch = Vec::new();
    for i in 0..2i64 {
        batch.push(make_sess(
            &format!("claude-hit-{i}"),
            "claude",
            repo0,
            now - 2_000_000 - i * 1_000,
            "Claude source_filter_token",
            Some("source_filter_token claude"),
            None,
            None,
            vec![],
        ));
    }
    for i in 0..520i64 {
        batch.push(make_sess(
            &format!("codex-noise-{i:03}"),
            "codex",
            repo0,
            now - 1_000_000 + i * 100,
            "Codex source_filter_token",
            Some("source_filter_token codex"),
            None,
            None,
            vec![],
        ));
    }
    batch.push(make_sess(
        "cold-ancient-1",
        "codex",
        repo0,
        now - 120 * day_ms,
        "Cold archive ancient_cold_needle",
        Some("ancient_cold_needle over 90d"),
        None,
        None,
        vec![],
    ));
    for chunk in batch.chunks(100) {
        ingest(&base_url, &owner.admin_token, repo0, chunk.to_vec()).await;
    }

    let tok = &owner.admin_token;
    assert_eq!(
        query_ids(
            &base_url,
            tok,
            TeamQueryRequest::SearchSessions {
                query: "lateral_global_token".into(),
                source: None,
                repo_remote: None,
                limit: Some(5)
            }
        )
        .await,
        vec!["r49-main", "r48-main", "r47-main", "r46-main", "r45-main"]
    );
    assert_eq!(
        query_ids(
            &base_url,
            tok,
            TeamQueryRequest::SearchMessages {
                query: "lateral_global_token".into(),
                session_id: None,
                limit: Some(3)
            }
        )
        .await,
        vec!["r49-main", "r48-main", "r47-main"]
    );
    assert_eq!(
        query_ids(
            &base_url,
            tok,
            TeamQueryRequest::ListSessions {
                repo_remote: None,
                author: None,
                limit: Some(4)
            }
        )
        .await,
        vec!["r49-main", "r48-main", "r47-main", "r46-main"]
    );
    assert_eq!(
        query_ids(
            &base_url,
            tok,
            TeamQueryRequest::FileHistory {
                path: "shared/auth_guard.rs".into(),
                repo_remote: None,
                limit: Some(3)
            }
        )
        .await,
        vec!["r49-main", "r48-main", "r47-main"]
    );
    assert_eq!(
        query_ids(
            &base_url,
            tok,
            TeamQueryRequest::SearchSessions {
                query: "source_filter_token".into(),
                source: Some("claude".into()),
                repo_remote: None,
                limit: Some(10)
            }
        )
        .await,
        vec!["claude-hit-0", "claude-hit-1"]
    );
    assert_eq!(
        query_ids(
            &base_url,
            tok,
            TeamQueryRequest::SearchSessions {
                query: "ancient_cold_needle".into(),
                source: None,
                repo_remote: None,
                limit: Some(5)
            }
        )
        .await,
        vec!["cold-ancient-1"]
    );
    assert_eq!(
        query_ids(
            &base_url,
            tok,
            TeamQueryRequest::SearchMessages {
                query: "ancient_cold_needle".into(),
                session_id: None,
                limit: Some(5)
            }
        )
        .await,
        vec!["cold-ancient-1"]
    );
}

#[tokio::test]
async fn scoped_pr_and_commit_lineage_matches_full_correlate_with_300_distractors() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("lin_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = provision_owner_db(&pool.get().await.unwrap(), "Acme Lin", "owner@lin.io")
        .await
        .unwrap();
    let (base_url, state) = spawn_replica(
        pool.clone(),
        Arc::new(LocalEnvelopeKms::new(generate_random_32())),
        false,
    )
    .await;

    let repo = "github.com/acme/lineage-scale";
    create_group(&base_url, &owner.admin_token, "github.com/acme").await;
    enable_repo(&base_url, &owner.admin_token, repo).await;

    let (pid, wrapped_dek): (String, Vec<u8>) = {
        let row = pool
            .get()
            .await
            .unwrap()
            .query_one(
                "SELECT id, wrapped_dek FROM projects WHERE canonical_remote = $1",
                &[&repo],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };

    let (now, hour_ms, day_ms) = (now_ms(), 3_600_000i64, 86_400_000i64);
    {
        let db = pool.get().await.unwrap();
        for n in 1..=320i64 {
            let ts = now - (30 + n) * day_ms;
            let sha = format!("{n:040x}");
            let br = format!("hist/b-{n}");
            let files = vec![format!("hist/f_{n}.rs")];
            seed_pr_and_commit(&db, &pid, n, &br, &sha, &files, ts, ts).await;
        }
        for (n, br, sha, files, op, mg) in [
            (
                901i64,
                "feat/auth-gin",
                "a111111000000000000000000000000000000001",
                vec!["src/auth.rs".into()],
                now - 2 * hour_ms,
                now - hour_ms,
            ),
            (
                902i64,
                "feat/sha-match",
                "b222222000000000000000000000000000000002",
                vec!["src/crypto.rs".into()],
                now - 3 * hour_ms,
                now - hour_ms,
            ),
            (
                903i64,
                "feat/obs-url",
                "c333333000000000000000000000000000000003",
                vec!["src/search.rs".into()],
                now - 4 * hour_ms,
                now - hour_ms,
            ),
            (
                904i64,
                "feat/win-files",
                "d444444000000000000000000000000000000004",
                vec!["src/win_a.rs".into(), "src/win_b.rs".into()],
                now - 90 * 60_000,
                now - 30 * 60_000,
            ),
        ] {
            seed_pr_and_commit(&db, &pid, n, br, sha, &files, op, mg).await;
        }
    }

    ingest(
        &base_url,
        &owner.admin_token,
        repo,
        vec![
            make_sess(
                "lin-branch",
                "codex",
                repo,
                now - hour_ms,
                "Branch",
                None,
                Some("feat/auth-gin"),
                None,
                vec![file_ev(1, "src/auth.rs")],
            ),
            make_sess(
                "lin-sha",
                "codex",
                repo,
                now - hour_ms,
                "SHA",
                None,
                Some("main"),
                Some("b222222000000000000000000000000000000002"),
                vec![file_ev(1, "src/crypto.rs")],
            ),
            make_sess(
                "lin-obs",
                "codex",
                repo,
                now - hour_ms,
                "Obs",
                None,
                Some("main"),
                None,
                vec![IngestEventPayload {
                    seq: 1,
                    kind: "command".into(),
                    target: Some(
                        "gh pr view https://github.com/acme/lineage-scale/pull/903".into(),
                    ),
                    files: vec![],
                }],
            ),
            make_sess(
                "lin-win",
                "codex",
                repo,
                now - 45 * 60_000,
                "Win",
                None,
                Some("main"),
                None,
                vec![file_ev(1, "src/win_a.rs"), file_ev(2, "src/win_b.rs")],
            ),
        ],
    )
    .await;

    let snap = |pool: DbPool, pid: String| async move {
        let db = pool.get().await.unwrap();
        let prs: Vec<(String, i64, String, i32, Vec<String>)> = db
            .query(
                "SELECT session_id, pr_number, confidence_tier, confidence_score, matched_signals
                 FROM session_lineage_links WHERE project_id = $1 ORDER BY session_id, pr_number",
                &[&pid],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
            .collect();
        let commits: Vec<(String, String, Option<i64>, String, i32)> = db
            .query(
                "SELECT session_id, commit_sha, pr_number, confidence_tier, confidence_score
                 FROM session_commit_links WHERE project_id = $1 ORDER BY session_id, commit_sha",
                &[&pid],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
            .collect();
        (prs, commits)
    };

    let (scoped_prs, scoped_commits) = snap(pool.clone(), pid.clone()).await;
    assert!(scoped_prs.len() >= 4, "got {scoped_prs:?}");
    assert!(
        correlate_project_lineage(&state, &owner.tenant_id, false, &pid, &wrapped_dek)
            .await
            .is_ok()
    );
    let (full_prs, full_commits) = snap(pool, pid).await;
    assert_eq!(scoped_prs, full_prs);
    assert_eq!(scoped_commits, full_commits);
}
