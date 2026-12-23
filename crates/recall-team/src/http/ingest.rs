use super::*;
use flate2::Compression;
use flate2::write::GzEncoder;
use std::io::Write;
use team_proto::api::{IngestBatchRequest, IngestBatchResponse};

pub(crate) trait UploadAuthorization {
    fn token(&self) -> &str;
    fn confirm(&self) -> Result<()>;
}

#[cfg(test)]
impl UploadAuthorization for str {
    fn token(&self) -> &str {
        self
    }
    fn confirm(&self) -> Result<()> {
        Ok(())
    }
}

const INGEST_RETRY_DELAY: Duration = Duration::from_millis(250);
const INGEST_TIMEOUT: Duration = Duration::from_secs(105);
const GZIP_MIN_BYTES: usize = 1024;

fn is_retryable_ingest_status(status: u16) -> bool {
    matches!(status, 502..=504)
}

pub(super) fn encode_ingest_body(raw: &[u8]) -> Result<(Option<&'static str>, Vec<u8>)> {
    if raw.len() >= GZIP_MIN_BYTES {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(raw).context("gzip ingest batch")?;
        let compressed = encoder.finish().context("finish gzip ingest batch")?;
        if compressed.len() < raw.len() {
            return Ok((Some("gzip"), compressed));
        }
    }
    Ok((None, raw.to_vec()))
}

pub(crate) fn post_ingest_raw(
    cfg: &mut TeamClientConfig,
    token: &(impl crate::http::UploadAuthorization + ?Sized),
    path: &str,
    remote: &str,
    raw_body: &[u8],
) -> Result<(u16, String)> {
    let agent = build_agent(INGEST_TIMEOUT)?;
    let url = format!("{}{path}", cfg.server_url.trim_end_matches('/'));
    let (content_encoding, body) = encode_ingest_body(raw_body)?;
    for attempt in 0..2 {
        token.confirm()?;
        let token = token.token();
        let mut request = agent
            .post(&url)
            .header("Authorization", &format!("Bearer {token}"))
            .header("Content-Type", "application/json");
        if let Some(project) = cfg.enabled_projects.get(remote) {
            request = request
                .header("X-Recall-User-Id", &cfg.user_id)
                .header("X-Recall-Project-Id", &project.project_id);
        }
        if let Some(enc) = content_encoding {
            request = request.header("Content-Encoding", enc);
        }
        let resp = request.send(&body[..]);
        let mut resp = match resp {
            Ok(r) => r,
            Err(_) if attempt == 0 => {
                std::thread::sleep(INGEST_RETRY_DELAY);
                continue;
            }
            Err(err) => return Err(err).with_context(|| format!("connect to {url}")),
        };
        let status = resp.status().as_u16();
        if is_retryable_ingest_status(status) && attempt == 0 {
            drop(resp);
            std::thread::sleep(INGEST_RETRY_DELAY);
            continue;
        }
        let text = match resp.body_mut().read_to_string() {
            Ok(t) => t,
            Err(_) if attempt == 0 => {
                std::thread::sleep(INGEST_RETRY_DELAY);
                continue;
            }
            Err(err) => return Err(err).context("read response"),
        };
        if !matches!(status, 200 | 404 | 405)
            && let Some((_, err)) = check_revocation(&cfg.server_url, token, &text)
        {
            bail!("{}: {}", err.code, err.message);
        }
        return Ok((status, text));
    }
    bail!("ingest failed after retry")
}

pub fn ingest_batch(
    cfg: &mut TeamClientConfig,
    token: &(impl crate::http::UploadAuthorization + ?Sized),
    req: &IngestBatchRequest,
) -> Result<IngestBatchResponse> {
    let raw_body = serde_json::to_vec(req).context("serialize ingest batch")?;
    let (status, text) = post_ingest_raw(
        cfg,
        token,
        "/v1/sessions/ingest",
        &req.repo_remote,
        &raw_body,
    )?;
    if status != 200 {
        bail!("ingest failed with HTTP {status}: {text}");
    }
    serde_json::from_str(&text).context("parse ingest response")
}
