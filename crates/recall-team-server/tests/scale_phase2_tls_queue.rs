mod scale_support;

use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, DbPool, connect_db_pool};
use recall_team_server::db_tls::PgTlsConfig;
use recall_team_server::lineage_queue::{
    StepOutcome, ensure_lineage_worker_spawned, step_lineage_job,
};
use recall_team_server::router::build_router;
use recall_team_server::state::AppState;
use scale_support::{
    create_group, enable_repo, ingest, make_sess, post_json, seed_pr_and_commit, spawn_replica,
    test_db_url,
};
use serde_json::json;
use sha2::Sha256;
use team_proto::api::FlushKeysRequest;
use tempfile::tempdir;
use tokio::net::TcpListener;
use uuid::Uuid;

#[tokio::test]
async fn async_webhook_queue_returns_queued_recovers_crashed_lease_and_finishes_all_slices() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("p2q_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let db = pool.get().await.unwrap();
        provision_owner_db(&db, "Acme Queue", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mut state_raw = AppState::with_options(
        pool.clone(),
        Arc::clone(&kms),
        Duration::from_secs(300),
        None,
        Some(url.clone()),
    )
    .unwrap();
    Arc::get_mut(&mut state_raw)
        .unwrap()
        .webhook_inline_budget_ms = Some(0);
    state_raw
        .lineage_worker_started
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let app = build_router(Arc::clone(&state_raw));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let token = owner.admin_token;
    let tenant_id = owner.tenant_id;
    create_group(&url, &token, "github.com/acme").await;
    let repo = "github.com/acme/async-pr";
    enable_repo(&url, &token, repo).await;
    let pr_ts: i64 = 1_792_062_000_000;

    let (st, txt) = post_json(
        format!("{url}/v1/admin/tenant/forge"),
        Some(token.clone()),
        json!({ "webhook_secret": "whsec_async_99" }),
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
            99,
            "feat/async-99",
            "9999999111111111111111111111111111111111",
            &["src/queue.rs".into()],
            pr_ts - 300_000,
            pr_ts - 60_000,
        )
        .await;
        db.execute(
            "UPDATE project_pull_requests SET state = 'open', merged_at_ms = NULL, merge_commit_sha = NULL WHERE project_id = $1 AND pr_number = 99",
            &[&pid],
        )
        .await
        .unwrap();
    }

    let mut batch = Vec::with_capacity(50);
    for i in 0..1_200i64 {
        batch.push(make_sess(
            &format!("pr99-sess-{i:04}"),
            "codex",
            repo,
            pr_ts - 120_000 + i * 10,
            "PR 99 Linked",
            Some("work on pr 99"),
            Some("feat/async-99"),
            Some("9999999111111111111111111111111111111111"),
            Vec::new(),
        ));
        if batch.len() == 50 {
            ingest(&url, &token, repo, std::mem::take(&mut batch)).await;
        }
    }
    if !batch.is_empty() {
        ingest(&url, &token, repo, batch).await;
    }

    let unlinked = make_sess(
        "pr99-unlinked-new",
        "codex",
        repo,
        pr_ts - 200_000,
        "PR 99 Unlinked",
        Some("new work on feat/async-99"),
        Some("feat/async-99"),
        None,
        Vec::new(),
    );
    ingest(&url, &token, repo, vec![unlinked]).await;
    {
        let db = pool.get().await.unwrap();
        db.execute(
            "DELETE FROM session_lineage_links WHERE project_id = $1 AND session_id = 'pr99-unlinked-new'",
            &[&pid],
        )
        .await
        .unwrap();
        db.execute(
            "UPDATE sessions SET outcome_badge = NULL, is_merged_pr = FALSE WHERE project_id = $1 AND session_id = 'pr99-unlinked-new'",
            &[&pid],
        )
        .await
        .unwrap();
    }

    let wh_body = serde_json::to_vec(&json!({
        "action": "closed",
        "repository": { "html_url": "https://github.com/acme/async-pr", "default_branch": "main" },
        "pull_request": {
            "number": 99,
            "title": "PR 99",
            "state": "closed",
            "merged": true,
            "html_url": "https://github.com/acme/async-pr/pull/99",
            "created_at": "2026-10-15T10:00:00Z",
            "updated_at": "2026-10-15T11:00:00Z",
            "merged_at": "2026-10-15T11:00:00Z",
            "merge_commit_sha": "aaaaaaa111111111111111111111111111111111",
            "head": { "ref": "feat/async-99", "sha": "9999999111111111111111111111111111111111" },
            "base": { "ref": "main", "sha": "0000000111111111111111111111111111111111" }
        }
    }))
    .unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(b"whsec_async_99").unwrap();
    mac.update(&wh_body);
    let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));

    let wh_url = format!("{url}/v1/webhooks/github/{tenant_id}");
    let t0 = Instant::now();
    let (wh_st, wh_txt) = tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut resp = agent
            .post(&wh_url)
            .header("Content-Type", "application/json")
            .header("X-GitHub-Event", "pull_request")
            .header("X-GitHub-Delivery", "deliv-async-99")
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
    let elapsed = t0.elapsed();
    assert_eq!(wh_st, 200, "webhook failed: {wh_txt}");
    let wh_json: serde_json::Value = serde_json::from_str(&wh_txt).unwrap();
    assert_eq!(wh_json["status"], "queued");
    assert!(
        elapsed < Duration::from_secs(2),
        "webhook too slow: {elapsed:?}"
    );

    let first_step = match step_lineage_job(&state_raw, None).await {
        Ok(step) => step,
        Err(err) => panic!("step_lineage_job failed: {} ({})", err.code, err.message),
    };
    assert!(matches!(
        first_step,
        StepOutcome::SliceCompletedMoreRemains(_)
    ));

    let (job_id, saved_cursor): (i64, Option<String>) = {
        let db = pool.get().await.unwrap();
        let r = db
            .query_one(
                "SELECT id, after_linked_session_id FROM webhook_lineage_jobs WHERE project_id = $1",
                &[&pid],
            )
            .await
            .unwrap();
        let id: i64 = r.get(0);
        let cur: Option<String> = r.get(1);
        db.execute(
            "UPDATE webhook_lineage_jobs SET lease_until_ms = $2, attempts = 1 WHERE id = $1",
            &[&id, &(now_ms() - 1_000)],
        )
        .await
        .unwrap();
        (id, cur)
    };
    assert_eq!(saved_cursor.as_deref(), Some("pr99-sess-0499"));
    assert!(job_id > 0);

    let worker_a = AppState::with_options(
        pool.clone(),
        Arc::clone(&kms),
        Duration::from_secs(300),
        None,
        Some(url.clone()),
    )
    .unwrap();
    let worker_b = AppState::with_options(
        pool.clone(),
        Arc::clone(&kms),
        Duration::from_secs(300),
        None,
        Some(url.clone()),
    )
    .unwrap();
    ensure_lineage_worker_spawned(&worker_a);
    ensure_lineage_worker_spawned(&worker_b);

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let remaining: i64 = {
            let db = pool.get().await.unwrap();
            db.query_one("SELECT COUNT(*) FROM webhook_lineage_jobs", &[])
                .await
                .unwrap()
                .get(0)
        };
        if remaining == 0 {
            break;
        }
        assert!(Instant::now() < deadline, "lineage workers timed out");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let merged_after: i64 = {
        let db = pool.get().await.unwrap();
        db.query_one(
            "SELECT COUNT(*) FROM sessions WHERE project_id = $1 AND is_merged_pr = TRUE AND outcome_badge = 'Merged in PR #99'",
            &[&pid],
        )
        .await
        .unwrap()
        .get(0)
    };
    assert_eq!(merged_after, 1_201);
}

fn find_pg_bin(name: &str) -> Option<PathBuf> {
    if let Ok(out) = Command::new("which").arg(name).output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(PathBuf::from(s));
        }
    }
    let candidates = [
        "/opt/homebrew/opt/postgresql@17/bin",
        "/opt/homebrew/opt/postgresql@16/bin",
        "/usr/local/opt/postgresql@17/bin",
        "/usr/lib/postgresql/17/bin",
        "/usr/lib/postgresql/16/bin",
        "/usr/lib/postgresql/15/bin",
        "/usr/lib/postgresql/14/bin",
    ];
    for dir in candidates {
        let p = Path::new(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(entries) = fs::read_dir("/usr/lib/postgresql") {
        for entry in entries.flatten() {
            let p = entry.path().join("bin").join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn run_openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

struct PgGuard {
    pg_ctl: PathBuf,
    pgdata: PathBuf,
}

impl Drop for PgGuard {
    fn drop(&mut self) {
        let _ = Command::new(&self.pg_ctl)
            .args([
                "-D",
                &self.pgdata.to_string_lossy(),
                "-m",
                "immediate",
                "stop",
            ])
            .output();
    }
}

#[tokio::test]
async fn postgres_tls_hostssl_verifies_ca_hostname_and_listen_notify() {
    let dir = tempdir().unwrap();
    let missing_ca = dir.path().join("missing.pem");
    assert!(
        PgTlsConfig::from_parts(
            "postgres://postgres@127.0.0.1:5432/db",
            Some("verify-full"),
            Some(&missing_ca.to_string_lossy()),
        )
        .is_err()
    );
    let empty_ca = dir.path().join("empty.pem");
    fs::write(&empty_ca, "").unwrap();
    assert!(
        PgTlsConfig::from_parts(
            "postgres://postgres@127.0.0.1:5432/db",
            Some("verify-full"),
            Some(&empty_ca.to_string_lossy()),
        )
        .is_err()
    );

    let (Some(initdb), Some(pg_ctl)) = (find_pg_bin("initdb"), find_pg_bin("pg_ctl")) else {
        assert!(
            std::env::var_os("CI").is_none(),
            "initdb and pg_ctl must be installed in CI to run live PostgreSQL TLS test"
        );
        return;
    };

    let ca_key = dir.path().join("ca.key");
    let ca_crt = dir.path().join("ca.crt");
    let wrong_ca_key = dir.path().join("wrong-ca.key");
    let wrong_ca_crt = dir.path().join("wrong-ca.crt");
    let srv_key = dir.path().join("server.key");
    let srv_csr = dir.path().join("server.csr");
    let srv_crt = dir.path().join("server.crt");
    let ext_file = dir.path().join("server.ext");
    fs::write(
        &ext_file,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:db.internal\n",
    )
    .unwrap();

    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        &ca_key.to_string_lossy(),
        "-out",
        &ca_crt.to_string_lossy(),
        "-days",
        "2",
        "-subj",
        "/CN=RecallTestCA",
    ]);
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        &wrong_ca_key.to_string_lossy(),
        "-out",
        &wrong_ca_crt.to_string_lossy(),
        "-days",
        "2",
        "-subj",
        "/CN=WrongTestCA",
    ]);
    run_openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        &srv_key.to_string_lossy(),
        "-out",
        &srv_csr.to_string_lossy(),
        "-subj",
        "/CN=db.internal",
    ]);
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        &srv_csr.to_string_lossy(),
        "-CA",
        &ca_crt.to_string_lossy(),
        "-CAkey",
        &ca_key.to_string_lossy(),
        "-CAcreateserial",
        "-out",
        &srv_crt.to_string_lossy(),
        "-days",
        "2",
        "-extfile",
        &ext_file.to_string_lossy(),
    ]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&srv_key, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let pgdata = dir.path().join("pgdata");
    let pgsock = dir.path().join("sock");
    fs::create_dir_all(&pgsock).unwrap();
    let init_out = Command::new(&initdb)
        .args([
            "-D",
            &pgdata.to_string_lossy(),
            "-A",
            "trust",
            "-U",
            "postgres",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "initdb failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    fs::write(
        pgdata.join("pg_hba.conf"),
        "local all all trust\nhostssl all all 127.0.0.1/32 trust\nhostssl all all ::1/128 trust\n",
    )
    .unwrap();
    let mut pg_conf = fs::read_to_string(pgdata.join("postgresql.conf")).unwrap();
    pg_conf.push_str(&format!(
        "\nssl = on\nssl_cert_file = '{}'\nssl_key_file = '{}'\n",
        srv_crt.display(),
        srv_key.display()
    ));
    fs::write(pgdata.join("postgresql.conf"), pg_conf).unwrap();

    let port = {
        let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let pg_log = dir.path().join("pg.log");
    let start_out = Command::new(&pg_ctl)
        .args([
            "-D",
            &pgdata.to_string_lossy(),
            "-o",
            &format!("-p {port} -k {} -h 127.0.0.1", pgsock.display()),
            "-l",
            &pg_log.to_string_lossy(),
            "start",
        ])
        .output()
        .unwrap();
    assert!(
        start_out.status.success(),
        "pg_ctl start failed: {}\n{}",
        String::from_utf8_lossy(&start_out.stderr),
        fs::read_to_string(&pg_log).unwrap_or_default()
    );
    let _guard = PgGuard { pg_ctl, pgdata };

    let url_ip = format!("postgres://postgres@127.0.0.1:{port}/postgres");
    let url_localhost = format!("postgres://postgres@localhost:{port}/postgres");
    let ca_str = ca_crt.to_string_lossy().to_string();
    let wrong_ca_str = wrong_ca_crt.to_string_lossy().to_string();

    let cfg_disable = PgTlsConfig::from_parts(&url_ip, Some("disable"), None).unwrap();
    assert!(
        DbPool::connect_with_tls(&url_ip, None, 4, cfg_disable)
            .await
            .is_err()
    );

    let cfg_wrong_ca =
        PgTlsConfig::from_parts(&url_ip, Some("verify-full"), Some(&wrong_ca_str)).unwrap();
    assert!(
        DbPool::connect_with_tls(&url_ip, None, 4, cfg_wrong_ca)
            .await
            .is_err()
    );

    let cfg_wrong_ca_verify_ca =
        PgTlsConfig::from_parts(&url_localhost, Some("verify-ca"), Some(&wrong_ca_str)).unwrap();
    assert!(
        DbPool::connect_with_tls(&url_localhost, None, 4, cfg_wrong_ca_verify_ca)
            .await
            .is_err()
    );

    let cfg_wrong_host =
        PgTlsConfig::from_parts(&url_localhost, Some("verify-full"), Some(&ca_str)).unwrap();
    assert!(
        DbPool::connect_with_tls(&url_localhost, None, 4, cfg_wrong_host)
            .await
            .is_err()
    );

    let cfg_verify_ca =
        PgTlsConfig::from_parts(&url_localhost, Some("verify-ca"), Some(&ca_str)).unwrap();
    let pool_ca = DbPool::connect_with_tls(&url_localhost, None, 4, cfg_verify_ca)
        .await
        .unwrap();
    let one: i32 = pool_ca
        .get()
        .await
        .unwrap()
        .query_one("SELECT 1", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(one, 1);

    let cfg_full_1 = PgTlsConfig::from_parts(&url_ip, Some("verify-full"), Some(&ca_str)).unwrap();
    let cfg_full_2 = PgTlsConfig::from_parts(&url_ip, Some("verify-full"), Some(&ca_str)).unwrap();
    let pool1 = DbPool::connect_with_tls(&url_ip, None, 8, cfg_full_1)
        .await
        .unwrap();
    let pool2 = DbPool::connect_with_tls(&url_ip, None, 8, cfg_full_2)
        .await
        .unwrap();
    let owner = {
        let db = pool1.get().await.unwrap();
        provision_owner_db(&db, "Acme TLS", "owner@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let (url1, _s1) = spawn_replica(pool1, Arc::clone(&kms), true).await;
    let (url2, s2) = spawn_replica(pool2, Arc::clone(&kms), true).await;
    create_group(&url1, &owner.admin_token, "github.com/acme").await;
    enable_repo(&url1, &owner.admin_token, "github.com/acme/tls-repo").await;
    ingest(
        &url2,
        &owner.admin_token,
        "github.com/acme/tls-repo",
        vec![make_sess(
            "tls-s1",
            "codex",
            "github.com/acme/tls-repo",
            now_ms(),
            "TLS Session",
            Some("tls_verified_token"),
            None,
            None,
            Vec::new(),
        )],
    )
    .await;
    assert_eq!(s2.dek_cache.lock().unwrap().len(), 1);

    let (st, txt) = post_json(
        format!("{url1}/v1/admin/flush-keys"),
        Some(owner.admin_token.clone()),
        FlushKeysRequest {
            revoke_kms: false,
            restore_kms: false,
        },
    )
    .await;
    assert_eq!(st, 200, "flush-keys failed: {txt}");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if s2.dek_cache.lock().unwrap().is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "TLS LISTEN/NOTIFY did not flush replica 2 DEK cache"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
