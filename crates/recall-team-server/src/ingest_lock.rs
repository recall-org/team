use std::collections::BTreeSet;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use flate2::read::GzDecoder;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use team_proto::api::{
    IngestEventPayload, IngestSessionPayload, advance_event_chain, advance_message_chain,
    chain_to_hex,
};
use team_proto::tokenizer::{
    hmac_blind_hashes_i64, hmac_file_path_hashes_i64, hmac_observation_hashes_i64,
};
use tokio::sync::OwnedSemaphorePermit;
use tokio_postgres::Transaction;

use crate::crypto::{MAX_DECOMPRESSED_BLOB_BYTES, encrypt_blob, session_aad};
use crate::ingest_conflict::fork_display_title;
use crate::session_chunks::normalize_ingest_timestamps;
use crate::state::{ApiError, AppState};

pub const MAX_INGEST_DECOMPRESSED_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_V2_INGEST_DECOMPRESSED_BYTES: usize = 129 * 1024 * 1024;
pub const LARGE_INGEST_THRESHOLD_BYTES: usize = 4 * 1024 * 1024;
const LARGE_GZIP_WIRE_HINT_BYTES: usize = 512 * 1024;
pub const LARGE_INGEST_PERMIT_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) async fn acquire_large_ingest_permit(
    state: &AppState,
) -> Result<OwnedSemaphorePermit, ApiError> {
    tokio::time::timeout(
        LARGE_INGEST_PERMIT_TIMEOUT,
        Arc::clone(&state.large_ingest_permits).acquire_owned(),
    )
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "db_busy",
            "large ingest concurrency limit busy",
        )
    })?
    .map_err(|_| ApiError::internal("large ingest semaphore closed"))
}

enum DecodeOutcome<T> {
    Parsed(T),
    NeedsLargePermit,
    Err(ApiError),
}

fn decode_and_parse_blocking<T: DeserializeOwned>(
    body: &[u8],
    is_gzip: bool,
    has_permit: bool,
    max_decompressed_bytes: usize,
) -> DecodeOutcome<T> {
    let raw_json = if is_gzip {
        let mut decoder = GzDecoder::new(body);
        let mut out = Vec::with_capacity(body.len().saturating_mul(2).min(1024 * 1024));
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match decoder.read(&mut buf) {
                Ok(n) => n,
                Err(err) => {
                    return DecodeOutcome::Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_gzip",
                        format!("invalid gzip ingest payload: {err}"),
                    ));
                }
            };
            if n == 0 {
                break;
            }
            let next_len = out.len().saturating_add(n);
            if next_len > max_decompressed_bytes {
                return DecodeOutcome::Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "decompressed ingest payload exceeds limit",
                ));
            }
            if !has_permit && next_len > LARGE_INGEST_THRESHOLD_BYTES {
                return DecodeOutcome::NeedsLargePermit;
            }
            out.extend_from_slice(&buf[..n]);
        }
        std::borrow::Cow::Owned(out)
    } else {
        if body.len() > max_decompressed_bytes {
            return DecodeOutcome::Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "ingest payload exceeds limit",
            ));
        }
        std::borrow::Cow::Borrowed(body)
    };

    match serde_json::from_slice::<T>(&raw_json) {
        Ok(req) => DecodeOutcome::Parsed(req),
        Err(err) => DecodeOutcome::Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            format!("invalid ingest JSON: {err}"),
        )),
    }
}

pub async fn decode_ingest_payload_with_permit<T: DeserializeOwned + Send + 'static>(
    state: &AppState,
    headers: &HeaderMap,
    body: Bytes,
    mut permit: Option<OwnedSemaphorePermit>,
    max_decompressed_bytes: usize,
) -> Result<(T, Option<OwnedSemaphorePermit>), ApiError> {
    let mut enc_iter = headers.get_all("content-encoding").iter();
    let enc_header = enc_iter.next();
    if enc_iter.next().is_some() {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_encoding",
            "multiple Content-Encoding headers are not supported",
        ));
    }
    let encoding = match enc_header {
        None => "",
        Some(v) => v
            .to_str()
            .map_err(|_| {
                ApiError::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "unsupported_encoding",
                    "invalid Content-Encoding header",
                )
            })?
            .trim(),
    };

    let is_gzip = if encoding.is_empty() || encoding.eq_ignore_ascii_case("identity") {
        false
    } else if encoding.eq_ignore_ascii_case("gzip") {
        true
    } else {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_encoding",
            "unsupported Content-Encoding",
        ));
    };

    let needs_upfront_permit = permit.is_none()
        && if is_gzip {
            body.len() > LARGE_GZIP_WIRE_HINT_BYTES
        } else {
            body.len() > LARGE_INGEST_THRESHOLD_BYTES
        };
    if needs_upfront_permit {
        permit = Some(acquire_large_ingest_permit(state).await?);
    }

    let first_body = body.clone();
    let has_permit = permit.is_some();
    let outcome = tokio::task::spawn_blocking(move || {
        decode_and_parse_blocking::<T>(&first_body, is_gzip, has_permit, max_decompressed_bytes)
    })
    .await
    .map_err(ApiError::internal)?;

    match outcome {
        DecodeOutcome::Parsed(req) => Ok((req, permit)),
        DecodeOutcome::Err(err) => Err(err),
        DecodeOutcome::NeedsLargePermit => {
            permit = Some(acquire_large_ingest_permit(state).await?);
            let retry_outcome = tokio::task::spawn_blocking(move || {
                decode_and_parse_blocking::<T>(&body, true, true, max_decompressed_bytes)
            })
            .await
            .map_err(ApiError::internal)?;
            match retry_outcome {
                DecodeOutcome::Parsed(req) => Ok((req, permit)),
                DecodeOutcome::Err(err) => Err(err),
                DecodeOutcome::NeedsLargePermit => {
                    Err(ApiError::internal("unexpected permit retry"))
                }
            }
        }
    }
}

pub fn is_retryable_tx_error(err: &tokio_postgres::Error) -> bool {
    matches!(
        err.as_db_error().map(|db_err| db_err.code().code()),
        Some("40P01" | "40001")
    )
}

pub async fn lock_project_shards_in_order(
    tx: &Transaction<'_>,
    project_id: &str,
    session_ids: &[&str],
) -> Result<(), tokio_postgres::Error> {
    if session_ids.is_empty() {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO project_session_stats_shards (project_id, shard, active_count, max_sort_ts_ms)
         SELECT DISTINCT $1, (abs(hashtext(sid)::BIGINT) % 64)::SMALLINT, 0, NULL::BIGINT
         FROM UNNEST($2::TEXT[]) AS u(sid)
         ORDER BY 2 ASC
         ON CONFLICT (project_id, shard) DO NOTHING",
        &[&project_id, &session_ids],
    )
    .await?;
    tx.query(
        "SELECT shard
         FROM project_session_stats_shards
         WHERE project_id = $1
           AND shard = ANY(
               ARRAY(
                   SELECT DISTINCT (abs(hashtext(sid)::BIGINT) % 64)::SMALLINT
                   FROM UNNEST($2::TEXT[]) AS u(sid)
                   ORDER BY 1 ASC
               )
           )
         ORDER BY shard ASC
         FOR UPDATE",
        &[&project_id, &session_ids],
    )
    .await?;
    Ok(())
}

pub async fn lock_project_shard_api(
    tx: &Transaction<'_>,
    project_id: &str,
    session_id: &str,
) -> Result<(), ApiError> {
    lock_project_shards_in_order(tx, project_id, &[session_id])
        .await
        .map_err(ApiError::internal)
}

pub(crate) use crate::ingest::clean_preview_text;

pub(crate) fn compute_tokens_digest(blind_hashes: &[i64], file_hashes: &[i64]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    for hash in blind_hashes {
        hasher.update(hash.to_le_bytes());
    }
    hasher.update([0xff]);
    for hash in file_hashes {
        hasher.update(hash.to_le_bytes());
    }
    hasher.finalize().to_vec()
}

pub fn collect_event_paths(events: &[IngestEventPayload]) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for event in events {
        if let Some(target) = &event.target
            && !target.trim().is_empty()
            && (event.kind.starts_with("file_") || target.contains('/') || target.contains('.'))
        {
            paths.insert(target.clone());
        }
        for file in &event.files {
            if !file.trim().is_empty() {
                paths.insert(file.clone());
            }
        }
    }
    paths.into_iter().collect()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EncryptedHeader {
    pub title: String,
    pub excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reply_excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_chain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ev_chain: Option<String>,
    #[serde(default)]
    pub msg_chunk_count: u32,
    #[serde(default)]
    pub ev_chunk_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncompressed_bytes: Option<usize>,
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewind_floor_ts_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub abandoned_msg_prefixes: Vec<(usize, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub abandoned_ev_prefixes: Vec<(usize, String)>,
}

pub(crate) struct PreparedSession {
    pub(crate) session_id: String,
    pub(crate) source: String,
    pub(crate) source_id: String,
    pub(crate) started_at: i64,
    pub(crate) updated_at: Option<i64>,
    pub(crate) sort_ts_ms: i64,
    pub(crate) message_count: usize,
    pub(crate) event_count: usize,
    pub(crate) msg_chain: String,
    pub(crate) ev_chain: String,
    pub(crate) msg_prefix_chains: Vec<[u8; 32]>,
    pub(crate) ev_prefix_chains: Vec<[u8; 32]>,
    pub(crate) git_branch: Option<String>,
    pub(crate) head_commit: Option<String>,
    pub(crate) web_url: String,
    pub(crate) header: EncryptedHeader,
    pub(crate) enc_header: Vec<u8>,
    pub(crate) enc_messages: Vec<u8>,
    pub(crate) enc_events: Vec<u8>,
    pub(crate) tokens_digest: Vec<u8>,
    pub(crate) blind_hashes: Vec<i64>,
    pub(crate) content_blind_hashes: Vec<i64>,
    pub(crate) file_hashes: Vec<i64>,
}

pub(crate) fn map_encrypt_err(err: anyhow::Error) -> ApiError {
    if err.to_string().contains("exceeds maximum size") {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("session blob exceeds {MAX_DECOMPRESSED_BLOB_BYTES} byte limit"),
        )
    } else {
        ApiError::internal(err)
    }
}

pub(crate) fn compute_session_index_hashes_split(
    dek: &[u8; 32],
    title: &str,
    summary: Option<&str>,
    git_branch: Option<&str>,
    messages: &[team_proto::federation::TeamMessage],
    events: &[IngestEventPayload],
) -> (Vec<i64>, Vec<i64>, Vec<i64>, Vec<u8>) {
    let mut meta_corpus = String::new();
    meta_corpus.push_str(title);
    meta_corpus.push(' ');
    if let Some(s) = summary {
        meta_corpus.push_str(s);
        meta_corpus.push(' ');
    }
    if let Some(branch) = git_branch {
        meta_corpus.push_str(branch);
        meta_corpus.push(' ');
    }
    let mut content_corpus = String::new();
    for msg in messages {
        content_corpus.push_str(&msg.content);
        content_corpus.push(' ');
    }
    let file_paths = collect_event_paths(events);
    for path in &file_paths {
        content_corpus.push_str(path);
        content_corpus.push(' ');
    }

    let mut content_blind = hmac_blind_hashes_i64(dek, &content_corpus);
    for ev in events {
        if let Some(target) = &ev.target
            && !target.trim().is_empty()
        {
            content_blind.extend(hmac_observation_hashes_i64(dek, target));
        }
    }
    content_blind.sort_unstable();
    content_blind.dedup();

    let mut blind_hashes = content_blind.clone();
    blind_hashes.extend(hmac_blind_hashes_i64(dek, &meta_corpus));
    blind_hashes.sort_unstable();
    blind_hashes.dedup();

    let mut file_hashes: Vec<i64> = Vec::new();
    for path in &file_paths {
        file_hashes.extend(hmac_file_path_hashes_i64(dek, path));
    }
    file_hashes.sort_unstable();
    file_hashes.dedup();

    let tokens_digest = compute_tokens_digest(&blind_hashes, &file_hashes);
    (blind_hashes, content_blind, file_hashes, tokens_digest)
}

pub(crate) fn compute_session_index_hashes(
    dek: &[u8; 32],
    title: &str,
    summary: Option<&str>,
    git_branch: Option<&str>,
    messages: &[team_proto::federation::TeamMessage],
    events: &[IngestEventPayload],
) -> (Vec<i64>, Vec<i64>, Vec<u8>) {
    let (blind, _, files, digest) =
        compute_session_index_hashes_split(dek, title, summary, git_branch, messages, events);
    (blind, files, digest)
}

pub(crate) fn prepare_session(
    state: &AppState,
    tenant_id: &str,
    project_id: &str,
    dek: &[u8; 32],
    session: &IngestSessionPayload,
    server_now_ms: i64,
) -> Result<PreparedSession, ApiError> {
    let (norm_started, norm_updated, sort_ts_ms) =
        normalize_ingest_timestamps(session.started_at, session.updated_at, server_now_ms);
    let excerpt = session
        .summary
        .as_deref()
        .and_then(|s| clean_preview_text(s, 240))
        .or_else(|| {
            session
                .messages
                .iter()
                .filter(|m| m.role.eq_ignore_ascii_case("user"))
                .find_map(|m| clean_preview_text(&m.content, 240))
        })
        .or_else(|| {
            session
                .messages
                .iter()
                .find_map(|m| clean_preview_text(&m.content, 240))
        });
    let last_reply_excerpt = session
        .messages
        .iter()
        .rev()
        .filter(|m| m.role.eq_ignore_ascii_case("assistant"))
        .find_map(|m| clean_preview_text(&m.content, 240));

    let messages_json = serde_json::to_vec(&session.messages).map_err(ApiError::internal)?;
    let events_json = serde_json::to_vec(&session.events).map_err(ApiError::internal)?;
    let total_uncompressed = messages_json.len().saturating_add(events_json.len());
    if total_uncompressed > MAX_DECOMPRESSED_BLOB_BYTES as usize {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("session blob exceeds {MAX_DECOMPRESSED_BLOB_BYTES} byte limit"),
        ));
    }

    let mut msg_prefix_chains = Vec::with_capacity(session.messages.len().saturating_add(1));
    let mut cur_m = [0u8; 32];
    msg_prefix_chains.push(cur_m);
    for msg in &session.messages {
        cur_m = advance_message_chain(cur_m, std::slice::from_ref(msg));
        msg_prefix_chains.push(cur_m);
    }
    let mut ev_prefix_chains = Vec::with_capacity(session.events.len().saturating_add(1));
    let mut cur_e = [0u8; 32];
    ev_prefix_chains.push(cur_e);
    for ev in &session.events {
        cur_e = advance_event_chain(cur_e, std::slice::from_ref(ev));
        ev_prefix_chains.push(cur_e);
    }
    let msg_chain = chain_to_hex(cur_m);
    let ev_chain = chain_to_hex(cur_e);
    let display_title = fork_display_title(&session.session_id, &session.title);
    let header = EncryptedHeader {
        title: display_title.clone(),
        excerpt,
        summary: session.summary.clone(),
        last_reply_excerpt,
        message_count: Some(session.messages.len()),
        event_count: Some(session.events.len()),
        msg_chain: Some(msg_chain.clone()),
        ev_chain: Some(ev_chain.clone()),
        msg_chunk_count: 0,
        ev_chunk_count: 0,
        uncompressed_bytes: Some(total_uncompressed),
        revision: 0,
        rewind_floor_ts_ms: None,
        abandoned_msg_prefixes: Vec::new(),
        abandoned_ev_prefixes: Vec::new(),
    };
    let header_json = serde_json::to_vec(&header).map_err(ApiError::internal)?;
    if total_uncompressed.saturating_add(header_json.len()) > MAX_DECOMPRESSED_BLOB_BYTES as usize {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("session blob exceeds {MAX_DECOMPRESSED_BLOB_BYTES} byte limit"),
        ));
    }
    let enc_header = encrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, &session.session_id, "header"),
        &header_json,
    )
    .map_err(map_encrypt_err)?;
    drop(header_json);

    let enc_messages = encrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, &session.session_id, "messages"),
        &messages_json,
    )
    .map_err(map_encrypt_err)?;
    drop(messages_json);

    let enc_events = encrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, &session.session_id, "events"),
        &events_json,
    )
    .map_err(map_encrypt_err)?;
    drop(events_json);

    let (blind_hashes, content_blind_hashes, file_hashes, tokens_digest) =
        compute_session_index_hashes_split(
            dek,
            &display_title,
            session.summary.as_deref(),
            session.git_branch.as_deref(),
            &session.messages,
            &session.events,
        );

    Ok(PreparedSession {
        session_id: session.session_id.clone(),
        source: session.source.clone(),
        source_id: session.source_id.clone(),
        started_at: norm_started,
        updated_at: norm_updated,
        sort_ts_ms,
        message_count: session.messages.len(),
        event_count: session.events.len(),
        msg_chain,
        ev_chain,
        msg_prefix_chains,
        ev_prefix_chains,
        git_branch: session.git_branch.clone(),
        head_commit: session.head_commit.clone(),
        web_url: state.session_web_url(project_id, &session.session_id),
        header,
        enc_header,
        enc_messages,
        enc_events,
        tokens_digest,
        blind_hashes,
        content_blind_hashes,
        file_hashes,
    })
}
