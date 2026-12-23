use std::io::{Read, Write};
use std::net::{TcpListener as StdTcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use recall_team_server::admin::provision_owner_db;
use recall_team_server::crypto::{LocalEnvelopeKms, generate_random_32, now_ms};
use recall_team_server::db::{DEFAULT_DB_POOL_SIZE, connect_db_pool};
use recall_team_server::janitor::spawn_janitor_for_state;
use recall_team_server::lineage::WebhookLineageScope;
use recall_team_server::lineage_queue::{
    enqueue_webhook_lineage_job, ensure_lineage_worker_spawned,
};
use recall_team_server::shutdown::serve_with_graceful_shutdown;
use recall_team_server::state::AppState;
use team_proto::api::{
    CreateGroupRequest, EnableProjectRequest, IngestBatchRequest, IngestEventPayload,
    IngestSessionPayload, Visibility,
};
use team_proto::federation::TeamMessage;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use uuid::Uuid;

fn test_db_url() -> Option<String> {
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ if std::env::var("CI").is_ok() => panic!("TEST_DATABASE_URL must be set in CI"),
        _ => None,
    }
}

async fn post_json<Req: serde::Serialize + Send + 'static>(
    url: String,
    token: Option<String>,
    body: Req,
) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut req = agent.post(&url);
        if let Some(t) = token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        let mut resp = req.send_json(&body).unwrap();
        (
            resp.status().as_u16(),
            resp.body_mut().read_to_string().unwrap(),
        )
    })
    .await
    .unwrap()
}

async fn get_text(url: String, token: Option<String>) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut req = agent.get(&url);
        if let Some(t) = token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        let mut resp = req.call().unwrap();
        (
            resp.status().as_u16(),
            resp.body_mut().read_to_string().unwrap(),
        )
    })
    .await
    .unwrap()
}

async fn create_group(base_url: &str, token: &str, prefix: &str) {
    let (st, txt) = post_json(
        format!("{base_url}/v1/admin/groups"),
        Some(token.into()),
        CreateGroupRequest {
            host_prefix: prefix.into(),
            visibility: Visibility::Private,
            maintainer_only_create: false,
        },
    )
    .await;
    assert_eq!(st, 200, "create_group failed: {txt}");
}

async fn enable_repo(base_url: &str, token: &str, repo: &str) {
    let (st, txt) = post_json(
        format!("{base_url}/v1/projects/enable"),
        Some(token.into()),
        EnableProjectRequest {
            repo_remote: repo.into(),
            aliases: Vec::new(),
            visibility: None,
        },
    )
    .await;
    assert_eq!(st, 200, "enable_repo failed: {txt}");
}

async fn ingest(base_url: &str, token: &str, repo: &str, sessions: Vec<IngestSessionPayload>) {
    let (st, txt) = post_json(
        format!("{base_url}/v1/sessions/ingest"),
        Some(token.into()),
        IngestBatchRequest {
            repo_remote: repo.into(),
            sessions,
        },
    )
    .await;
    assert_eq!(st, 200, "ingest failed: {txt}");
}

fn make_sess(
    sid: &str,
    source: &str,
    repo: &str,
    ts: i64,
    title: &str,
    msg_body: Option<&str>,
) -> IngestSessionPayload {
    let messages = msg_body
        .map(|body| {
            vec![TeamMessage {
                seq: 1,
                role: "user".into(),
                content: body.into(),
                timestamp: Some(ts),
            }]
        })
        .unwrap_or_default();
    IngestSessionPayload {
        session_id: sid.into(),
        source: source.into(),
        source_id: format!("src-{sid}"),
        title: title.into(),
        summary: None,
        started_at: ts,
        updated_at: Some(ts),
        git_branch: None,
        head_commit: None,
        repo_remote: Some(repo.into()),
        local_only: false,
        is_merged_pr: false,
        outcome_badge: None,
        web_url: None,
        messages,
        events: Vec::<IngestEventPayload>::new(),
    }
}

struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn read_http_response_head_and_body(stream: &mut TcpStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF while reading HTTP response headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
    let content_len: usize = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let total = hdr_end + content_len;
    while buf.len() < total {
        let n = stream.read(&mut tmp).unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    String::from_utf8_lossy(&buf[..buf.len().min(total)]).to_string()
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_drains_inflight_ingest_and_exits_zero() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let port = {
        let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let listen = format!("127.0.0.1:{port}");
    let base_url = format!("http://{listen}");
    let master_hex = hex::encode(generate_random_32());

    let mut child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_recall-team-server"))
            .args([
                "serve",
                "--listen",
                &listen,
                "--shutdown-timeout-secs",
                "10",
            ])
            .env("DATABASE_URL", &db_url)
            .env("RECALL_TEAM_MASTER_KEY_HEX", &master_hex)
            .env("RECALL_TEAM_PUBLIC_BASE_URL", &base_url)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn recall-team-server"),
    );

    let ready_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(mut s) = TcpStream::connect(&listen) {
            let _ = s.write_all(
                b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            if out.contains("200 OK") && out.contains("ok") {
                break;
            }
        }
        assert!(
            Instant::now() < ready_deadline,
            "server did not become healthy"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let pool = connect_db_pool(&db_url, None, 4).await.unwrap();
    let tag = Uuid::new_v4().simple().to_string();
    let owner = {
        let db = pool.get().await.unwrap();
        provision_owner_db(
            &db,
            &format!("Sigterm {tag}"),
            &format!("sig-{tag}@acme.io"),
        )
        .await
        .unwrap()
    };
    let prefix = format!("github.com/sigterm-{tag}");
    let repo = format!("{prefix}/app");
    create_group(&base_url, &owner.admin_token, &prefix).await;
    enable_repo(&base_url, &owner.admin_token, &repo).await;

    let sid = format!("sigterm-sess-{tag}");
    let body = serde_json::to_vec(&IngestBatchRequest {
        repo_remote: repo.clone(),
        sessions: vec![make_sess(
            &sid,
            "codex",
            &repo,
            now_ms(),
            "In-flight SIGTERM session",
            Some("graceful drain verified payload"),
        )],
    })
    .unwrap();
    let split = body.len() / 2;

    let mut slow_conn = TcpStream::connect(&listen).unwrap();
    slow_conn.set_nodelay(true).unwrap();
    let req_head = format!(
        "POST /v1/sessions/ingest HTTP/1.1\r\nHost: {listen}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        owner.admin_token,
        body.len()
    );
    slow_conn.write_all(req_head.as_bytes()).unwrap();
    slow_conn.write_all(&body[..split]).unwrap();
    slow_conn.flush().unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;

    let pid = child.0.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-s", "TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success(), "kill -s TERM failed");

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "server exited before in-flight request drained"
    );

    slow_conn.write_all(&body[split..]).unwrap();
    slow_conn.flush().unwrap();
    let resp = read_http_response_head_and_body(&mut slow_conn);
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "expected in-flight ingest to complete with 200 OK, got: {resp}"
    );
    assert!(
        resp.contains("\"accepted\":1"),
        "expected accepted=1 in response body, got: {resp}"
    );

    let exit_deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        if let Some(st) = child.0.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < exit_deadline,
            "server did not exit after draining in-flight request"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(
        status.code(),
        Some(0),
        "expected clean exit code 0 on SIGTERM, got: {status:?}"
    );

    let persisted: i64 = {
        let db = pool.get().await.unwrap();
        db.query_one(
            "SELECT COUNT(*) FROM sessions WHERE tenant_id = $1 AND session_id = $2",
            &[&owner.tenant_id, &sid],
        )
        .await
        .unwrap()
        .get(0)
    };
    assert_eq!(
        persisted, 1,
        "in-flight session must persist across SIGTERM"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_flips_healthz_zeros_deks_releases_leases_and_bounds_stalled_clients() {
    let Some(db_url) = test_db_url() else {
        return;
    };
    let schema = format!("gs_{}", Uuid::new_v4().simple());
    let pool = connect_db_pool(&db_url, Some(&schema), DEFAULT_DB_POOL_SIZE)
        .await
        .unwrap();
    let owner = {
        let db = pool.get().await.unwrap();
        provision_owner_db(&db, "Acme Drain", "drain@acme.io")
            .await
            .unwrap()
    };
    let kms = Arc::new(LocalEnvelopeKms::new(generate_random_32()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let state = AppState::with_options(
        pool.clone(),
        Arc::clone(&kms),
        Duration::from_secs(300),
        None,
        Some(base_url.clone()),
    )
    .unwrap();
    state.spawn_cache_invalidation_listener();
    ensure_lineage_worker_spawned(&state);
    spawn_janitor_for_state(&state);

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv_state = Arc::clone(&state);
    let srv_task = tokio::spawn(async move {
        serve_with_graceful_shutdown(listener, srv_state, Duration::from_secs(5), async move {
            let _ = stop_rx.await;
        })
        .await
    });

    let (st, txt) = get_text(format!("{base_url}/healthz"), None).await;
    assert_eq!(st, 200);
    assert_eq!(txt, "ok");

    create_group(&base_url, &owner.admin_token, "github.com/acme").await;
    let repo = "github.com/acme/drain";
    enable_repo(&base_url, &owner.admin_token, repo).await;
    ingest(
        &base_url,
        &owner.admin_token,
        repo,
        vec![make_sess(
            "drain-s1",
            "codex",
            repo,
            now_ms(),
            "Cache Warmup",
            Some("dek cache populated"),
        )],
    )
    .await;
    assert!(!state.dek_cache.lock().unwrap().is_empty());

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
        let mut db = pool.get().await.unwrap();
        let tx = db.transaction().await.unwrap();
        let scope = WebhookLineageScope {
            affected_pr_numbers: Vec::new(),
            commit_shas: Vec::new(),
            branches: Vec::new(),
            base_branch: "main".to_string(),
            window_start_ms: None,
            window_end_ms: None,
            observation_urls: Vec::new(),
        };
        enqueue_webhook_lineage_job(&tx, &owner.tenant_id, &pid, &scope, now_ms())
            .await
            .map_err(|e| e.message)
            .unwrap();
        tx.commit().await.unwrap();
        state.lineage_notify.notify_one();
    }

    let mut hold_conn = TcpStream::connect(addr).unwrap();
    let hold_body = serde_json::to_vec(&IngestBatchRequest {
        repo_remote: repo.to_string(),
        sessions: vec![make_sess(
            "drain-s2",
            "codex",
            repo,
            now_ms(),
            "Hold Inflight",
            Some("kept alive across shutdown trigger"),
        )],
    })
    .unwrap();
    let hold_split = hold_body.len() / 2;
    let hold_head = format!(
        "POST /v1/sessions/ingest HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        owner.admin_token,
        hold_body.len()
    );
    hold_conn.write_all(hold_head.as_bytes()).unwrap();
    hold_conn.write_all(&hold_body[..hold_split]).unwrap();
    hold_conn.flush().unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    state.initiate_shutdown();
    assert!(state.is_shutting_down());
    let (health_st, health_body) = get_text(format!("{base_url}/healthz"), None).await;
    assert_eq!(health_st, 503);
    assert_eq!(health_body, "shutting down");

    stop_tx.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;

    hold_conn.write_all(&hold_body[hold_split..]).unwrap();
    hold_conn.flush().unwrap();
    let hold_resp = read_http_response_head_and_body(&mut hold_conn);
    assert!(hold_resp.starts_with("HTTP/1.1 200 OK"));

    srv_task.await.unwrap().unwrap();
    assert!(
        state.dek_cache.lock().unwrap().is_empty(),
        "DEK cache must be zeroized before server exit"
    );

    let leased_jobs: i64 = {
        let db = pool.get().await.unwrap();
        db.query_one(
            "SELECT COUNT(*) FROM webhook_lineage_jobs WHERE lease_until_ms IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0)
    };
    assert_eq!(leased_jobs, 0, "no stale lineage job lease must remain");

    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let state2 = AppState::new(pool, kms, Duration::from_secs(300)).unwrap();
    let (stop_tx2, stop_rx2) = oneshot::channel::<()>();
    let srv_task2 = tokio::spawn(async move {
        serve_with_graceful_shutdown(listener2, state2, Duration::from_millis(300), async move {
            let _ = stop_rx2.await;
        })
        .await
    });

    let mut stalled = TcpStream::connect(addr2).unwrap();
    stalled
        .write_all(
            b"POST /v1/query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4096\r\n\r\npartial",
        )
        .unwrap();
    stalled.flush().unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;

    let started_drain = Instant::now();
    stop_tx2.send(()).unwrap();
    srv_task2.await.unwrap().unwrap();
    assert!(
        started_drain.elapsed() < Duration::from_secs(2),
        "bounded drain timeout must stop stalled clients"
    );
    drop(stalled);
}
