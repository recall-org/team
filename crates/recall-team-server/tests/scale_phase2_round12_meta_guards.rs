#[allow(dead_code)]
mod scale_support;

use std::sync::Arc;
use std::time::Duration;

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{
    LocalEnvelopeKms, decrypt_blob, encrypt_blob, generate_random_32, now_ms, session_aad,
};
use recall_team_server::db::DbPool;
use recall_team_server::ingest::EncryptedHeader;
use recall_team_server::kms::KmsProvider;
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use scale_support::{create_group, enable_repo, make_sess, post_json, test_db_url};
use team_proto::api::{
    ActivateInviteRequest, ActivateInviteResponse, IngestDeltaBase, IngestV2BatchRequest,
    IngestV2BatchResponse, IngestV2SessionEntry, InviteUserRequest, InviteUserResponse, Role,
    advance_message_chain, chain_to_hex,
};
use team_proto::federation::{TeamHit, TeamMessage, TeamQueryRequest, TeamQueryResponse};
use tokio::net::TcpListener;

async fn setup_r12m(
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

async fn search_hits(url: &str, token: &str, query: &str) -> Vec<TeamHit> {
    let (st, txt) = post_json(
        format!("{url}/v1/query"),
        Some(token.into()),
        TeamQueryRequest::SearchSessions {
            query: query.into(),
            source: None,
            repo_remote: None,
            limit: Some(20),
        },
    )
    .await;
    assert_eq!(st, 200, "search failed: {txt}");
    let TeamQueryResponse::Hits { hits } = serde_json::from_str(&txt).unwrap() else {
        panic!("expected Hits: {txt}");
    };
    hits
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

#[tokio::test]
async fn older_ts_growth_delta_search_purge_retract_order_and_exact_size_cap() {
    let Some((url, pool, kms, owner_token, tid)) = setup_r12m("r12meta").await else {
        return;
    };
    let repo_a = "github.com/acme/r12-a";
    let repo_b = "github.com/acme/r12-b";
    enable_repo(&url, &owner_token, repo_a).await;
    enable_repo(&url, &owner_token, repo_b).await;
    let dev_token = invite_dev(&url, &owner_token, "dev@r12meta.test").await;
    let now = now_ms();

    let meta_sid = "s-r12-meta-fresh";
    let m1 = mk_msg(1, "user", now - 50_000, "first");
    let m2 = mk_msg(2, "assistant", now - 40_000, "second");
    let new_sha = "2".repeat(40);
    let mut s_new = make_sess(
        meta_sid,
        "claude-code",
        repo_a,
        now - 40_000,
        "NewTitleKw",
        None,
        Some("feat/new-branch"),
        Some(&new_sha),
        vec![],
    );
    s_new.summary = Some("NewSummaryKw".into());
    s_new.messages = vec![m1.clone(), m2.clone()];
    assert_eq!(
        send_v2(
            &url,
            &dev_token,
            repo_a,
            vec![IngestV2SessionEntry {
                session: s_new,
                delta: None,
                replace_base: None,
            }],
        )
        .await
        .accepted,
        1
    );

    let m3 = mk_msg(3, "user", now - 45_000, "third older ts");
    let mut s_old_full = make_sess(
        meta_sid,
        "claude-code",
        repo_a,
        now - 45_000,
        "OldTitleKw",
        None,
        Some("feat/old-branch"),
        Some(&"1".repeat(40)),
        vec![],
    );
    s_old_full.summary = Some("OldSummaryKw".into());
    s_old_full.messages = vec![m1.clone(), m2.clone(), m3.clone()];
    assert_eq!(
        send_v2(
            &url,
            &dev_token,
            repo_a,
            vec![IngestV2SessionEntry {
                session: s_old_full,
                delta: None,
                replace_base: None,
            }],
        )
        .await
        .accepted,
        1
    );
    let hit_after_full = get_hit(&url, &dev_token, meta_sid).await;
    assert_eq!(hit_after_full.title.as_deref(), Some("NewTitleKw"));
    assert_eq!(hit_after_full.excerpt.as_deref(), Some("NewSummaryKw"));
    assert_eq!(hit_after_full.messages.len(), 3);

    let db = pool.get().await.unwrap();
    let pid_a: String = db
        .query_one(
            "SELECT id FROM projects WHERE canonical_remote = $1",
            &[&repo_a],
        )
        .await
        .unwrap()
        .get(0);
    let row_full = db
        .query_one(
            "SELECT git_branch, head_commit FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid_a, &meta_sid],
        )
        .await
        .unwrap();
    assert_eq!(
        row_full.get::<_, Option<String>>(0).as_deref(),
        Some("feat/new-branch")
    );
    assert_eq!(
        row_full.get::<_, Option<String>>(1).as_deref(),
        Some(new_sha.as_str())
    );

    let m4 = mk_msg(4, "user", now - 44_000, "fourth older delta");
    let c3 = chain_to_hex(advance_message_chain(
        [0u8; 32],
        &[m1.clone(), m2.clone(), m3.clone()],
    ));
    let c4 = chain_to_hex(advance_message_chain(
        [0u8; 32],
        &[m1.clone(), m2.clone(), m3.clone(), m4.clone()],
    ));
    let mut d_old = make_sess(
        meta_sid,
        "claude-code",
        repo_a,
        now - 44_000,
        "StaleDeltaTitle",
        None,
        Some("feat/stale-delta"),
        Some(&"0".repeat(40)),
        vec![],
    );
    d_old.summary = Some("StaleDeltaSummary".into());
    d_old.messages = vec![m4.clone()];
    assert_eq!(
        send_v2(
            &url,
            &dev_token,
            repo_a,
            vec![IngestV2SessionEntry {
                session: d_old,
                delta: Some(IngestDeltaBase {
                    base_message_count: 3,
                    base_event_count: 0,
                    base_msg_chain: c3,
                    base_ev_chain: chain_to_hex([0u8; 32]),
                    expected_msg_chain: c4.clone(),
                    expected_ev_chain: chain_to_hex([0u8; 32]),
                }),
                replace_base: None,
            }],
        )
        .await
        .accepted,
        1
    );
    let hit_after_delta = get_hit(&url, &dev_token, meta_sid).await;
    assert_eq!(hit_after_delta.title.as_deref(), Some("NewTitleKw"));
    assert_eq!(hit_after_delta.excerpt.as_deref(), Some("NewSummaryKw"));
    assert_eq!(hit_after_delta.messages.len(), 4);
    let row_delta = db
        .query_one(
            "SELECT git_branch, head_commit FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid_a, &meta_sid],
        )
        .await
        .unwrap();
    assert_eq!(
        row_delta.get::<_, Option<String>>(0).as_deref(),
        Some("feat/new-branch")
    );
    assert_eq!(
        row_delta.get::<_, Option<String>>(1).as_deref(),
        Some(new_sha.as_str())
    );

    let wrapped_dek: Vec<u8> = db
        .query_one("SELECT wrapped_dek FROM projects WHERE id = $1", &[&pid_a])
        .await
        .unwrap()
        .get(0);
    let dek = kms.unwrap_dek(&wrapped_dek).unwrap();
    let enc_hdr: Vec<u8> = db
        .query_one(
            "SELECT encrypted_header FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid_a, &meta_sid],
        )
        .await
        .unwrap()
        .get(0);
    let mut hdr: EncryptedHeader = serde_json::from_slice(
        &decrypt_blob(
            &dek,
            &session_aad(&tid, &pid_a, meta_sid, "header"),
            &enc_hdr,
        )
        .unwrap(),
    )
    .unwrap();
    hdr.uncompressed_bytes = Some(1);
    let tampered_hdr = encrypt_blob(
        &dek,
        &session_aad(&tid, &pid_a, meta_sid, "header"),
        &serde_json::to_vec(&hdr).unwrap(),
    )
    .unwrap();
    db.execute(
        "UPDATE sessions SET encrypted_header = $3 WHERE project_id = $1 AND session_id = $2",
        &[&pid_a, &meta_sid, &tampered_hdr],
    )
    .await
    .unwrap();

    let m5 = mk_msg(5, "assistant", now - 5_000, "fresh update");
    let c5 = chain_to_hex(advance_message_chain(
        [0u8; 32],
        &[m1.clone(), m2.clone(), m3.clone(), m4.clone(), m5.clone()],
    ));
    let mut d_fresh = make_sess(
        meta_sid,
        "claude-code",
        repo_a,
        now - 5_000,
        "ReplacedFreshTitleKw",
        None,
        Some("feat/replaced-fresh-br"),
        None,
        vec![],
    );
    d_fresh.summary = Some("ReplacedFreshSummaryKw".into());
    d_fresh.messages = vec![m5.clone()];
    assert_eq!(
        send_v2(
            &url,
            &dev_token,
            repo_a,
            vec![IngestV2SessionEntry {
                session: d_fresh,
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
        .await
        .accepted,
        1
    );
    let healed_enc: Vec<u8> = db
        .query_one(
            "SELECT encrypted_header FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid_a, &meta_sid],
        )
        .await
        .unwrap()
        .get(0);
    let healed_hdr: EncryptedHeader = serde_json::from_slice(
        &decrypt_blob(
            &dek,
            &session_aad(&tid, &pid_a, meta_sid, "header"),
            &healed_enc,
        )
        .unwrap(),
    )
    .unwrap();
    let expected_bytes = serde_json::to_vec(&[m1, m2, m3, m4, m5]).unwrap().len() + 2;
    assert_eq!(healed_hdr.uncompressed_bytes, Some(expected_bytes));
    assert_eq!(
        search_hits(&url, &dev_token, "ReplacedFreshTitleKw")
            .await
            .len(),
        1
    );
    assert!(search_hits(&url, &dev_token, "NewTitleKw").await.is_empty());
    assert!(
        search_hits(&url, &dev_token, "NewSummaryKw")
            .await
            .is_empty()
    );

    let cap_sid = "s-r12-understated-cap";
    let big_m1 = mk_msg(1, "user", now - 20_000, &"a".repeat(68 * 1024 * 1024));
    let mut s_big = make_sess(
        cap_sid,
        "claude-code",
        repo_a,
        now - 20_000,
        "Big Base",
        None,
        None,
        None,
        vec![],
    );
    s_big.messages = vec![big_m1.clone()];
    assert_eq!(
        send_v2(
            &url,
            &dev_token,
            repo_a,
            vec![IngestV2SessionEntry {
                session: s_big,
                delta: None,
                replace_base: None,
            }],
        )
        .await
        .accepted,
        1
    );
    let big_enc_hdr: Vec<u8> = db
        .query_one(
            "SELECT encrypted_header FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&pid_a, &cap_sid],
        )
        .await
        .unwrap()
        .get(0);
    let mut big_hdr: EncryptedHeader = serde_json::from_slice(
        &decrypt_blob(
            &dek,
            &session_aad(&tid, &pid_a, cap_sid, "header"),
            &big_enc_hdr,
        )
        .unwrap(),
    )
    .unwrap();
    big_hdr.uncompressed_bytes = Some(1);
    let big_tampered = encrypt_blob(
        &dek,
        &session_aad(&tid, &pid_a, cap_sid, "header"),
        &serde_json::to_vec(&big_hdr).unwrap(),
    )
    .unwrap();
    db.execute(
        "UPDATE sessions SET encrypted_header = $3 WHERE project_id = $1 AND session_id = $2",
        &[&pid_a, &cap_sid, &big_tampered],
    )
    .await
    .unwrap();
    let big_m2 = mk_msg(2, "assistant", now - 10_000, &"b".repeat(65 * 1024 * 1024));
    let bc1 = chain_to_hex(advance_message_chain(
        [0u8; 32],
        std::slice::from_ref(&big_m1),
    ));
    let bc2 = chain_to_hex(advance_message_chain([0u8; 32], &[big_m1, big_m2.clone()]));
    let mut d_big = make_sess(
        cap_sid,
        "claude-code",
        repo_a,
        now - 10_000,
        "Big Base",
        None,
        None,
        None,
        vec![],
    );
    d_big.messages = vec![big_m2];
    let r_cap = send_v2(
        &url,
        &dev_token,
        repo_a,
        vec![IngestV2SessionEntry {
            session: d_big,
            delta: Some(IngestDeltaBase {
                base_message_count: 1,
                base_event_count: 0,
                base_msg_chain: bc1,
                base_ev_chain: chain_to_hex([0u8; 32]),
                expected_msg_chain: bc2,
                expected_ev_chain: chain_to_hex([0u8; 32]),
            }),
            replace_base: None,
        }],
    )
    .await;
    assert!(r_cap.rejected_oversize_ids.contains(&cap_sid.to_string()));
    let chunk_cnt: i64 = db
        .query_one(
            "SELECT COUNT(*) FROM session_blob_chunks WHERE project_id = $1 AND session_id = $2",
            &[&pid_a, &cap_sid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(chunk_cnt, 0);

    let pid_b: String = db
        .query_one(
            "SELECT id FROM projects WHERE canonical_remote = $1",
            &[&repo_b],
        )
        .await
        .unwrap()
        .get(0);
    let (early_repo, early_pid, late_repo, late_pid) = if pid_a < pid_b {
        (repo_a, pid_a.clone(), repo_b, pid_b.clone())
    } else {
        (repo_b, pid_b.clone(), repo_a, pid_a.clone())
    };
    let shared_sid = "s-r12-cross-proj";
    let fork_sid = format!("{shared_sid}~fork-112233445566");
    let s_fork = make_sess(
        &fork_sid,
        "claude-code",
        early_repo,
        now - 10_000,
        "Fork Only In Early Project",
        Some("fork only"),
        None,
        None,
        vec![],
    );
    let s_exact = make_sess(
        shared_sid,
        "claude-code",
        late_repo,
        now - 10_000,
        "Exact In Late Project",
        Some("exact row"),
        None,
        None,
        vec![],
    );
    assert_eq!(
        send_v2(
            &url,
            &dev_token,
            early_repo,
            vec![IngestV2SessionEntry {
                session: s_fork,
                delta: None,
                replace_base: None,
            }],
        )
        .await
        .accepted,
        1
    );
    assert_eq!(
        send_v2(
            &url,
            &dev_token,
            late_repo,
            vec![IngestV2SessionEntry {
                session: s_exact,
                delta: None,
                replace_base: None,
            }],
        )
        .await
        .accepted,
        1
    );
    let (st, txt) = post_json(
        format!("{url}/v1/query"),
        Some(dev_token),
        TeamQueryRequest::RetractSession {
            session_id: shared_sid.into(),
        },
    )
    .await;
    assert_eq!(st, 200, "cross-project retract failed: {txt}");
    let late_exists: i64 = db
        .query_one(
            "SELECT COUNT(*) FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&late_pid, &shared_sid],
        )
        .await
        .unwrap()
        .get(0);
    let early_fork_exists: i64 = db
        .query_one(
            "SELECT COUNT(*) FROM sessions WHERE project_id = $1 AND session_id = $2",
            &[&early_pid, &fork_sid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(late_exists, 0);
    assert_eq!(early_fork_exists, 1);
}
