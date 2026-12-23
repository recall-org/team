mod ingest;
pub(crate) use ingest::{UploadAuthorization, ingest_batch, post_ingest_raw};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use team_proto::api::{
    ActivateInviteRequest, ActivateInviteResponse, ApiErrorBody, EnableProjectRequest,
    EnableProjectResponse, MeResponse, WebTicketResponse,
};
use team_proto::federation::{TeamErrorCode, TeamQueryRequest, TeamQueryResponse};

use crate::config::{
    TeamClientConfig, acquire_revocation_lock, load_config, remove_config, save_config,
};
use crate::keychain::{delete_token, load_token};

pub fn build_agent(timeout: Duration) -> Result<ureq::Agent> {
    let tls = crate::tls::build_client_tls_config()?;
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .tls_config(tls)
        .build()
        .new_agent())
}

pub(crate) fn apply_revocation(
    server_url: &str,
    token: &str,
    code: &TeamErrorCode,
    remote: Option<&str>,
) -> Result<()> {
    if !matches!(
        code,
        TeamErrorCode::AccountRevoked | TeamErrorCode::ProjectRevoked
    ) {
        return Ok(());
    }
    let _config = acquire_revocation_lock()?;
    let Some(mut current) = load_config()? else {
        return Ok(());
    };
    if current.server_url != server_url || load_token(server_url)?.as_deref() != Some(token) {
        return Ok(());
    }
    if matches!(code, TeamErrorCode::AccountRevoked) {
        let _ = delete_token(server_url);
        remove_config()?;
    } else if let Some(remote) = remote
        && current.enabled_projects.remove(remote).is_some()
    {
        save_config(&current)?;
    }
    Ok(())
}

fn check_revocation(
    server_url: &str,
    token: &str,
    body: &str,
) -> Option<(TeamErrorCode, ApiErrorBody)> {
    let error: ApiErrorBody = serde_json::from_str(body).ok()?;
    let code = match error.code.as_str() {
        "account_revoked" => TeamErrorCode::AccountRevoked,
        "project_revoked" => TeamErrorCode::ProjectRevoked,
        _ => TeamErrorCode::Offline,
    };
    let _ = apply_revocation(server_url, token, &code, error.purge_repo_remote.as_deref());
    Some((code, error))
}

pub fn activate_invite(server_url: &str, invite_code: &str) -> Result<ActivateInviteResponse> {
    let agent = build_agent(Duration::from_secs(10))?;
    let url = format!("{}/v1/auth/activate", server_url.trim_end_matches('/'));
    let mut resp = agent
        .post(&url)
        .send_json(&ActivateInviteRequest {
            invite_code: invite_code.to_string(),
        })
        .with_context(|| format!("connect to {url}"))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().context("read response")?;
    if status != 200 {
        if let Ok(err) = serde_json::from_str::<ApiErrorBody>(&text) {
            bail!("{}: {}", err.code, err.message);
        }
        bail!("activation failed with HTTP {status}: {text}");
    }
    serde_json::from_str(&text).context("parse activation response")
}

pub fn fetch_me(server_url: &str, token: &str) -> Result<MeResponse> {
    let agent = build_agent(Duration::from_secs(10))?;
    let url = format!("{}/v1/me", server_url.trim_end_matches('/'));
    let mut resp = agent
        .get(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .call()
        .with_context(|| format!("connect to {url}"))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().context("read response")?;
    if status != 200 {
        if let Some((_, err)) = check_revocation(server_url, token, &text) {
            bail!("{}: {}", err.code, err.message);
        }
        bail!("GET /v1/me failed with HTTP {status}: {text}");
    }
    serde_json::from_str(&text).context("parse /v1/me response")
}

pub fn create_web_ticket(cfg: &mut TeamClientConfig, token: &str) -> Result<WebTicketResponse> {
    let agent = build_agent(Duration::from_secs(10))?;
    let url = format!(
        "{}/v1/auth/web-ticket",
        cfg.server_url.trim_end_matches('/')
    );
    let mut resp = agent
        .post(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .send_empty()
        .with_context(|| format!("connect to {url}"))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().context("read response")?;
    if status != 200 {
        if let Some((_, err)) = check_revocation(&cfg.server_url, token, &text) {
            bail!("{}: {}", err.code, err.message);
        }
        bail!("create web ticket failed with HTTP {status}: {text}");
    }
    serde_json::from_str(&text).context("parse web ticket response")
}

pub fn enable_project(
    cfg: &mut TeamClientConfig,
    token: &str,
    req: &EnableProjectRequest,
) -> Result<EnableProjectResponse> {
    let agent = build_agent(Duration::from_secs(10))?;
    let url = format!(
        "{}/v1/projects/enable",
        cfg.server_url.trim_end_matches('/')
    );
    let mut resp = agent
        .post(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(req)
        .with_context(|| format!("connect to {url}"))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().context("read response")?;
    if status != 200 {
        if let Some((_, err)) = check_revocation(&cfg.server_url, token, &text) {
            bail!("{}: {}", err.code, err.message);
        }
        bail!("enable project failed with HTTP {status}: {text}");
    }
    serde_json::from_str(&text).context("parse enable response")
}

const DEFAULT_QUERY_TIMEOUT_MS: u64 = 2_000;
const MIN_QUERY_TIMEOUT_MS: u64 = 200;
const MAX_QUERY_TIMEOUT_MS: u64 = 15_000;
const MAX_QUERY_RESPONSE_BYTES: u64 = 136 * 1024 * 1024;

fn parse_query_timeout_ms(raw: Option<&str>) -> Duration {
    let ms = raw
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(MIN_QUERY_TIMEOUT_MS, MAX_QUERY_TIMEOUT_MS))
        .unwrap_or(DEFAULT_QUERY_TIMEOUT_MS);
    Duration::from_millis(ms)
}

pub fn query_timeout() -> Duration {
    parse_query_timeout_ms(
        std::env::var("RECALL_TEAM_QUERY_TIMEOUT_MS")
            .ok()
            .as_deref(),
    )
}

pub fn query_server(
    cfg: &mut TeamClientConfig,
    token: &str,
    req: &TeamQueryRequest,
) -> TeamQueryResponse {
    let timeout = if matches!(req, TeamQueryRequest::GetSession { .. }) {
        query_timeout().max(Duration::from_secs(30))
    } else {
        query_timeout()
    };
    let agent = match build_agent(timeout) {
        Ok(a) => a,
        Err(err) => {
            return TeamQueryResponse::error(
                TeamErrorCode::Offline,
                format!("TLS configuration error: {err}"),
            );
        }
    };
    let url = format!("{}/v1/query", cfg.server_url.trim_end_matches('/'));
    let resp = agent
        .post(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("X-Recall-Surface", "cli_or_mcp")
        .send_json(req);
    let mut resp = match resp {
        Ok(r) => r,
        Err(_) => {
            return TeamQueryResponse::error(
                TeamErrorCode::Offline,
                "Team server unreachable; showing local results only.",
            );
        }
    };
    let status = resp.status().as_u16();
    let text = match resp
        .body_mut()
        .with_config()
        .limit(MAX_QUERY_RESPONSE_BYTES)
        .read_to_string()
    {
        Ok(t) => t,
        Err(_) => {
            return TeamQueryResponse::error(
                TeamErrorCode::Offline,
                "Team server returned unreadable response.",
            );
        }
    };
    if status != 200 {
        if let Some((code, err)) = check_revocation(&cfg.server_url, token, &text) {
            return TeamQueryResponse::error(code, err.message);
        }
        return TeamQueryResponse::error(
            TeamErrorCode::Offline,
            format!("Team server error (HTTP {status})."),
        );
    }
    match serde_json::from_str::<TeamQueryResponse>(&text) {
        Ok(TeamQueryResponse::Error { error }) => {
            let _ = apply_revocation(
                &cfg.server_url,
                token,
                &error.code,
                error.purge_repo_remote.as_deref(),
            );
            TeamQueryResponse::Error { error }
        }
        Ok(hits) => hits,
        Err(err) => TeamQueryResponse::error(
            TeamErrorCode::Offline,
            anyhow!("invalid server response: {err}").to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::ingest::encode_ingest_body;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use team_proto::api::IngestBatchRequest;

    use super::*;

    fn test_cfg(server_url: String) -> TeamClientConfig {
        TeamClientConfig {
            server_url,
            user_id: "u1".into(),
            email: "dev@acme.io".into(),
            tenant_name: "Acme".into(),
            excluded_remotes: Vec::new(),
            pii_patterns: Vec::new(),
            enabled_projects: BTreeMap::new(),
        }
    }

    fn read_full_http_request(stream: &mut std::net::TcpStream) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let hdr_end = loop {
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                }
            }
        };
        let header_str = String::from_utf8_lossy(&buf[..hdr_end]);
        let content_len: usize = header_str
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
        let total = hdr_end.saturating_add(content_len);
        while buf.len() < total {
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
    }

    fn finish_http_response(stream: &mut std::net::TcpStream) {
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut drain = [0u8; 64];
        while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
    }

    fn spawn_sequence_server(responses: Vec<&'static str>) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        std::thread::spawn(move || {
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                hits_bg.fetch_add(1, Ordering::SeqCst);
                read_full_http_request(&mut stream);
                let _ = stream.write_all(response.as_bytes());
                finish_http_response(&mut stream);
            }
        });
        (format!("http://{addr}"), hits)
    }

    #[test]
    fn ingest_batch_retries_once_on_503_and_never_retries_400() {
        let (url, hits) = spawn_sequence_server(vec![
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 36\r\nConnection: close\r\n\r\n{\"accepted\":1,\"skipped_retracted\":0}",
        ]);
        let mut cfg = test_cfg(url);
        let req = IngestBatchRequest {
            repo_remote: "github.com/acme/api".into(),
            sessions: Vec::new(),
        };
        let resp = ingest_batch(&mut cfg, "rtk_test", &req).unwrap();
        assert_eq!(resp.accepted, 1);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        let (url_400, hits_400) = spawn_sequence_server(vec![
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
        ]);
        let mut cfg_400 = test_cfg(url_400);
        let err = ingest_batch(&mut cfg_400, "rtk_test", &req).unwrap_err();
        assert!(err.to_string().contains("HTTP 400"));
        assert_eq!(hits_400.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn query_timeout_parses_defaults_and_clamps_bounds() {
        assert_eq!(parse_query_timeout_ms(None), Duration::from_millis(2_000));
        assert_eq!(
            parse_query_timeout_ms(Some("")),
            Duration::from_millis(2_000)
        );
        assert_eq!(
            parse_query_timeout_ms(Some("not-a-number")),
            Duration::from_millis(2_000)
        );
        assert_eq!(
            parse_query_timeout_ms(Some("50")),
            Duration::from_millis(200)
        );
        assert_eq!(
            parse_query_timeout_ms(Some(" 3500 ")),
            Duration::from_millis(3_500)
        );
        assert_eq!(
            parse_query_timeout_ms(Some("99999")),
            Duration::from_millis(15_000)
        );
        let live = query_timeout();
        assert!(live >= Duration::from_millis(MIN_QUERY_TIMEOUT_MS));
        assert!(live <= Duration::from_millis(MAX_QUERY_TIMEOUT_MS));
    }

    #[test]
    fn encode_ingest_body_gzips_large_payloads_losslessly() {
        let small = br#"{"small":true}"#;
        let (enc_small, out_small) = encode_ingest_body(small).unwrap();
        assert_eq!(enc_small, None);
        assert_eq!(out_small, small);

        let large = format!(
            r#"{{"payload":"{}"}}"#,
            "lossless transcript content ".repeat(120)
        )
        .into_bytes();
        let (enc_large, out_large) = encode_ingest_body(&large).unwrap();
        assert_eq!(enc_large, Some("gzip"));
        assert!(out_large.len() < large.len());
        let mut decoder = flate2::read::GzDecoder::new(&out_large[..]);
        let mut roundtrip = Vec::new();
        decoder.read_to_end(&mut roundtrip).unwrap();
        assert_eq!(roundtrip, large);
    }

    #[test]
    fn query_server_reads_lossless_response_over_ten_mib() {
        let big_content = "x".repeat(11 * 1024 * 1024);
        let resp_json = serde_json::to_string(&TeamQueryResponse::Hits {
            hits: vec![team_proto::federation::TeamHit {
                session_id: "s-11mb".into(),
                source: "codex".into(),
                title: Some("Big Session".into()),
                excerpt: None,
                author: None,
                outcome_badge: None,
                web_url: None,
                repo_remote: None,
                source_id: None,
                started_at: Some(1),
                updated_at: Some(2),
                message_seq: None,
                role: None,
                event_kind: None,
                event_target: None,
                event_seq: None,
                messages: vec![team_proto::federation::TeamMessage {
                    seq: 1,
                    role: "assistant".into(),
                    content: big_content.clone(),
                    timestamp: Some(2),
                }],
            }],
        })
        .unwrap();
        assert!(resp_json.len() > 10 * 1024 * 1024);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body_bytes = resp_json.into_bytes();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_full_http_request(&mut stream);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&body_bytes);
            finish_http_response(&mut stream);
        });

        let mut cfg = test_cfg(format!("http://{addr}"));
        let out = query_server(
            &mut cfg,
            "rtk_test",
            &TeamQueryRequest::GetSession {
                session_id: "s-11mb".into(),
            },
        );
        match out {
            TeamQueryResponse::Hits { hits } => {
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].messages[0].content.len(), big_content.len());
            }
            TeamQueryResponse::Error { error } => {
                panic!("expected lossless >10 MiB response, got error: {error:?}");
            }
        }
    }
}
