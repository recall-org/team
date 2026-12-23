mod support;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db_pool};
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use team_proto::api::{
    CreateGroupRequest, InviteUserRequest, InviteUserResponse, PiiPatternRule, RevokeUserRequest,
    Role, SetTenantPiiRequest, Visibility,
};
use tempfile::tempdir;
use tokio::net::TcpListener;
use uuid::Uuid;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_recall-team")
}

fn test_db_url() -> Option<String> {
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ if std::env::var("CI").is_ok() => panic!("TEST_DATABASE_URL must be set in CI"),
        _ => None,
    }
}

async fn post_admin<Req: serde::Serialize + Send + 'static>(
    url: String,
    token: String,
    body: Req,
) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut resp = agent
            .post(&url)
            .header("Authorization", &format!("Bearer {token}"))
            .send_json(&body)
            .unwrap();
        let st = resp.status().as_u16();
        let txt = resp.body_mut().read_to_string().unwrap();
        (st, txt)
    })
    .await
    .unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn client_login_policy_sync_pii_query_revocation_and_offline_fallback() {
    use std::os::unix::fs::PermissionsExt;

    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("c_{}", Uuid::new_v4().simple());
    let db = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = db.get().await.unwrap();
        provision_owner_db(&client, "Acme Client", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let state = AppState::new(db, kms, Duration::from_secs(300)).unwrap();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let (st, _) = post_admin(
        format!("{base_url}/v1/admin/groups"),
        owner.admin_token.clone(),
        CreateGroupRequest {
            host_prefix: "github.com/acme".into(),
            visibility: Visibility::Private,
            maintainer_only_create: false,
        },
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = post_admin(
        format!("{base_url}/v1/admin/tenant/pii"),
        owner.admin_token.clone(),
        SetTenantPiiRequest {
            pii_patterns: vec![PiiPatternRule {
                name: "ssn".into(),
                regex: r"\b\d{3}-\d{2}-\d{4}\b".into(),
            }],
        },
    )
    .await;
    assert_eq!(st, 204);

    let (_, alice_inv_body) = post_admin(
        format!("{base_url}/v1/admin/invites"),
        owner.admin_token.clone(),
        InviteUserRequest {
            email: "alice@acme.io".into(),
            tenant_role: None,
            group_prefix: Some("github.com/acme".into()),
            group_role: Some(Role::Developer),
            ttl_hours: Some(24),
        },
    )
    .await;
    let alice_inv: InviteUserResponse = serde_json::from_str(&alice_inv_body).unwrap();

    let (_, bob_inv_body) = post_admin(
        format!("{base_url}/v1/admin/invites"),
        owner.admin_token.clone(),
        InviteUserRequest {
            email: "bob@acme.io".into(),
            tenant_role: None,
            group_prefix: Some("github.com/acme".into()),
            group_role: Some(Role::Developer),
            ttl_hours: Some(24),
        },
    )
    .await;
    let bob_inv: InviteUserResponse = serde_json::from_str(&bob_inv_body).unwrap();

    let alice_cfg = tempdir().unwrap();
    let bob_cfg = tempdir().unwrap();

    let fake_recall = alice_cfg.path().join("fake-recall.sh");
    fs::write(
        &fake_recall,
        r#"#!/bin/sh
if [ "$1" = "session" ]; then
  echo '{"protocol_version":2,"retraction_version":1,"index_id":"test","records":[],"has_more":false,"reset":false}'
  exit 0
fi
if [ "$1" = "sync" ]; then
  exit 0
fi
if [ "$1" = "export" ]; then
  cat "$RECALL_TEAM_CONFIG_DIR/export.jsonl"
  exit 0
fi
exit 1
"#,
    )
    .unwrap();
    fs::write(alice_cfg.path().join("export.jsonl"), support::page("github.com/acme/ledger",0,Some((7,serde_json::json!({"record_type":"session","session":{"id":"sess-pii-1","source":"codex","source_id":"1","title":"Fix ledger 123-45-6789","summary":"Idempotency guard","repo_remote":"git@github.com:acme/ledger.git","started_at":1700000000000_i64},"messages":[{"seq":1,"role":"assistant","content":"Fixed idempotency_key for 123-45-6789"}],"events":[{"event_seq":1,"kind":"file_edit","target":"src/ledger.rs","files":[{"path":"src/ledger.rs"}]}]}))))).unwrap();
    fs::set_permissions(&fake_recall, fs::Permissions::from_mode(0o755)).unwrap();

    let base_clone = base_url.clone();
    let alice_path = alice_cfg.path().to_path_buf();
    let bob_path = bob_cfg.path().to_path_buf();
    let fake_path = fake_recall.clone();
    let alice_code = alice_inv.invite_code.clone();
    let bob_code = bob_inv.invite_code.clone();

    tokio::task::spawn_blocking(move || {
        let out = Command::new(bin())
            .args(["login", "--server", &base_clone, "--invite", &alice_code])
            .env("RECALL_TEAM_CONFIG_DIR", &alice_path)
            .env("RECALL_TEAM_NO_KEYCHAIN", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let policy: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(alice_path.join("team-policy.json")).unwrap())
                .unwrap();
        assert_eq!(
            policy["excluded_remotes"],
            serde_json::json!(["github.com/acme"])
        );

        let out = Command::new(bin())
            .args(["enable", "--remote", "git@github.com:acme/ledger.git"])
            .env("RECALL_TEAM_CONFIG_DIR", &alice_path)
            .env("RECALL_TEAM_NO_KEYCHAIN", "1")
            .env("RECALL_BIN", &fake_path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let out = Command::new(bin())
            .args(["login", "--server", &base_clone, "--invite", &bob_code])
            .env("RECALL_TEAM_CONFIG_DIR", &bob_path)
            .env("RECALL_TEAM_NO_KEYCHAIN", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let mut child = Command::new(bin())
            .arg("--recall-team-query")
            .env("RECALL_TEAM_CONFIG_DIR", &bob_path)
            .env("RECALL_TEAM_NO_KEYCHAIN", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(br#"{"operation":"search_sessions","query":"idempotency_key"}"#)
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("sess-pii-1"), "{text}");
        assert!(text.contains("[REDACTED:ssn]"), "{text}");
        assert!(!text.contains("123-45-6789"), "PII leaked: {text}");
    })
    .await
    .unwrap();

    let (st, _) = post_admin(
        format!("{base_url}/v1/admin/users/revoke"),
        owner.admin_token.clone(),
        RevokeUserRequest {
            email: "bob@acme.io".into(),
        },
    )
    .await;
    assert_eq!(st, 200);

    let bob_path_2 = bob_cfg.path().to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new(bin())
            .arg("--recall-team-query")
            .env("RECALL_TEAM_CONFIG_DIR", &bob_path_2)
            .env("RECALL_TEAM_NO_KEYCHAIN", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(br#"{"operation":"search_sessions","query":"idempotency_key"}"#)
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["error"]["code"], "account_revoked");
        assert!(!bob_path_2.join("team.json").exists());
        assert!(!bob_path_2.join("team.token").exists());
    })
    .await
    .unwrap();

    srv_handle.abort();
    let alice_path_2 = alice_cfg.path().to_path_buf();
    tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let mut child = Command::new(bin())
            .arg("--recall-team-query")
            .env("RECALL_TEAM_CONFIG_DIR", &alice_path_2)
            .env("RECALL_TEAM_NO_KEYCHAIN", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(br#"{"operation":"search_sessions","query":"idempotency_key"}"#)
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert!(started.elapsed() < Duration::from_millis(800));
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["error"]["code"], "offline");
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn client_incremental_sync_uses_v2_chunks_and_self_heals_on_resync_and_edit() {
    use std::os::unix::fs::PermissionsExt;

    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("ci_p2_{}", Uuid::new_v4().simple());
    let db = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let client = db.get().await.unwrap();
        provision_owner_db(&client, "Acme P2 Client", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let state = AppState::new(db.clone(), kms, Duration::from_secs(300)).unwrap();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let (st, _) = post_admin(
        format!("{base_url}/v1/admin/groups"),
        owner.admin_token.clone(),
        CreateGroupRequest {
            host_prefix: "github.com/acme".into(),
            visibility: Visibility::Private,
            maintainer_only_create: false,
        },
    )
    .await;
    assert_eq!(st, 200);
    let (_, inv_body) = post_admin(
        format!("{base_url}/v1/admin/invites"),
        owner.admin_token.clone(),
        InviteUserRequest {
            email: "dev@acme.io".into(),
            tenant_role: None,
            group_prefix: Some("github.com/acme".into()),
            group_role: Some(Role::Developer),
            ttl_hours: Some(24),
        },
    )
    .await;
    let inv: InviteUserResponse = serde_json::from_str(&inv_body).unwrap();

    let cfg_dir = tempdir().unwrap();
    let export_file = cfg_dir.path().join("export.jsonl");
    let fake_recall = cfg_dir.path().join("fake-recall-p2.sh");
    let retractions = cfg_dir.path().join("retractions.json");
    let mut page = serde_json::json!({
        "protocol_version":2, "retraction_version":1, "index_id":"test",
        "reset":false, "has_more":false, "records":[]
    });
    fs::write(&retractions, page.to_string()).unwrap();
    fs::write(
        &fake_recall,
        r#"#!/bin/sh
case "$1" in
  sync) exit 0 ;;
  export) cat "$RECALL_TEAM_CONFIG_DIR/export.jsonl" ;;
  session) cat "$RECALL_TEAM_CONFIG_DIR/retractions.json" ;;
  *) exit 1 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&fake_recall, fs::Permissions::from_mode(0o755)).unwrap();

    let write_export = |msgs_json: &str, ts: i64, cursor: i64| {
        let data = serde_json::json!({"session":{"id":"s-inc","source":"codex","source_id":"1","title":"Inc Sync","started_at":1760000000000_i64,"updated_at":ts},"messages":serde_json::from_str::<serde_json::Value>(msgs_json).unwrap(),"events":[]});
        let line = support::page("github.com/acme/inc", cursor - 1, Some((cursor, data)));
        fs::write(&export_file, line).unwrap();
    };

    write_export(
        r#"[{"seq":1,"role":"user","content":"turn_one","timestamp":1760000000000}]"#,
        1_760_000_001_000,
        1,
    );

    let run_cli = |args: Vec<&str>| {
        let cfg_p = cfg_dir.path().to_path_buf();
        let fake_p = fake_recall.clone();
        let owned: Vec<String> = args.into_iter().map(str::to_string).collect();
        tokio::task::spawn_blocking(move || {
            let out = Command::new(bin())
                .args(&owned)
                .env("RECALL_TEAM_CONFIG_DIR", &cfg_p)
                .env("RECALL_TEAM_NO_KEYCHAIN", "1")
                .env("RECALL_BIN", &fake_p)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{:?} failed: {}",
                owned.first(),
                String::from_utf8_lossy(&out.stderr)
            );
        })
    };

    run_cli(vec![
        "login",
        "--server",
        &base_url,
        "--invite",
        &inv.invite_code,
    ])
    .await
    .unwrap();
    run_cli(vec!["enable", "--remote", "git@github.com:acme/inc.git"])
        .await
        .unwrap();

    write_export(
        r#"[{"seq":1,"role":"user","content":"turn_one","timestamp":1760000000000},{"seq":2,"role":"assistant","content":"turn_two","timestamp":1760000002000}]"#,
        1_760_000_002_000,
        2,
    );
    run_cli(vec!["sync"]).await.unwrap();
    let chunk_cnt: i64 = db
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT COUNT(*) FROM session_blob_chunks WHERE session_id = 's-inc' AND kind = 'messages'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(chunk_cnt, 1, "turn 2 must append via ingest-v2 chunk");

    db.get()
        .await
        .unwrap()
        .execute("DELETE FROM sessions WHERE session_id = 's-inc'", &[])
        .await
        .unwrap();
    write_export(
        r#"[{"seq":1,"role":"user","content":"turn_one","timestamp":1760000000000},{"seq":2,"role":"assistant","content":"turn_two","timestamp":1760000002000},{"seq":3,"role":"user","content":"turn_three","timestamp":1760000003000}]"#,
        1_760_000_003_000,
        3,
    );
    run_cli(vec!["sync"]).await.unwrap();

    let cfg_resync = cfg_dir.path().to_path_buf();
    let resync_text = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(bin())
            .arg("--recall-team-query")
            .env("RECALL_TEAM_CONFIG_DIR", &cfg_resync)
            .env("RECALL_TEAM_NO_KEYCHAIN", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(br#"{"operation":"get_session","session_id":"s-inc"}"#)
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).into_owned()
    })
    .await
    .unwrap();
    assert!(
        resync_text.contains("turn_one")
            && resync_text.contains("turn_two")
            && resync_text.contains("turn_three"),
        "needs_full_resync must restore all 3 turns independently: {resync_text}"
    );

    write_export(
        r#"[{"seq":1,"role":"user","content":"turn_one_edited","timestamp":1760000000000},{"seq":2,"role":"assistant","content":"turn_two","timestamp":1760000002000},{"seq":3,"role":"user","content":"turn_three","timestamp":1760000003000},{"seq":4,"role":"assistant","content":"turn_four","timestamp":1760000004000}]"#,
        1_760_000_004_000,
        4,
    );
    run_cli(vec!["sync"]).await.unwrap();

    let cfg_p = cfg_dir.path().to_path_buf();
    let out_text = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(bin())
            .arg("--recall-team-query")
            .env("RECALL_TEAM_CONFIG_DIR", &cfg_p)
            .env("RECALL_TEAM_NO_KEYCHAIN", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(br#"{"operation":"get_session","session_id":"s-inc"}"#)
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).into_owned()
    })
    .await
    .unwrap();
    assert!(out_text.contains("turn_one_edited"), "{out_text}");
    assert!(out_text.contains("turn_four"), "{out_text}");

    run_cli(vec!["disable", "--remote", "git@github.com:acme/inc.git"])
        .await
        .unwrap();
    use sha2::Digest;
    page["records"] = serde_json::json!([{
        "operation_id":Uuid::new_v4().to_string(),
        "session_key":hex::encode(sha2::Sha256::digest(b"s-inc"))
    }]);
    fs::write(retractions, page.to_string()).unwrap();
    let original = fs::read_to_string(cfg_dir.path().join("team.token")).unwrap();
    run_cli(vec!["logout"]).await.unwrap();
    run_cli(vec![
        "login",
        "--server",
        &base_url,
        "--token",
        &owner.admin_token,
    ])
    .await
    .unwrap();
    run_cli(vec!["sync"]).await.unwrap();
    assert!(
        db.get()
            .await
            .unwrap()
            .query_opt("SELECT 1 FROM sessions WHERE session_id='s-inc'", &[])
            .await
            .unwrap()
            .is_some()
    );
    run_cli(vec![
        "login",
        "--server",
        &base_url,
        "--token",
        original.trim(),
    ])
    .await
    .unwrap();
    run_cli(vec!["sync"]).await.unwrap();
    assert!(
        db.get()
            .await
            .unwrap()
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM retracted_sessions WHERE session_id='s-inc')
            AND NOT EXISTS(SELECT 1 FROM sessions WHERE session_id='s-inc')",
                &[]
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
}
