use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::http::StatusCode;
use team_proto::api::{
    IngestDeltaBase, IngestEventPayload, IngestSessionPayload, advance_event_chain,
    advance_message_chain, chain_to_hex, hex_to_chain,
};
use team_proto::federation::TeamMessage;
use tokio::sync::OwnedSemaphorePermit;
use tokio_postgres::Transaction;
use zeroize::Zeroizing;

use crate::crypto::{MAX_DECOMPRESSED_BLOB_BYTES, encrypt_blob, session_aad};
use crate::ingest_conflict::{GuardErr, fork_display_title};
use crate::ingest_lock::{
    EncryptedHeader, LARGE_INGEST_THRESHOLD_BYTES, acquire_large_ingest_permit, clean_preview_text,
    compute_session_index_hashes, compute_session_index_hashes_split, map_encrypt_err,
};
use crate::session_chunks::{
    CompactOutcome, decrypt_verified_events, decrypt_verified_messages, load_chunks_for_single,
    normalize_ingest_timestamps, upsert_search_index, upsert_search_meta,
};
use crate::state::{ApiError, AppState};

pub(crate) struct PreparedDelta {
    pub(crate) session_id: String,
    pub(crate) title: String,
    pub(crate) summary: Option<String>,
    pub(crate) sort_ts_ms: i64,
    pub(crate) git_branch: Option<String>,
    pub(crate) head_commit: Option<String>,
    pub(crate) web_url: String,
    pub(crate) delta: IngestDeltaBase,
    pub(crate) chains_valid: bool,
    pub(crate) msg_step_chains: Vec<(usize, String)>,
    pub(crate) ev_step_chains: Vec<(usize, String)>,
    pub(crate) messages: Vec<TeamMessage>,
    pub(crate) events: Vec<IngestEventPayload>,
    pub(crate) msgs_json: Option<Vec<u8>>,
    pub(crate) evs_json: Option<Vec<u8>>,
    pub(crate) delta_user_excerpt: Option<String>,
    pub(crate) delta_any_excerpt: Option<String>,
    pub(crate) delta_last_reply: Option<String>,
    pub(crate) blind_hashes: Vec<i64>,
    pub(crate) content_blind_hashes: Vec<i64>,
    pub(crate) file_hashes: Vec<i64>,
}

pub(crate) enum TxErr {
    Forbidden,
    Api(ApiError),
    Db(tokio_postgres::Error),
}

impl From<tokio_postgres::Error> for TxErr {
    fn from(err: tokio_postgres::Error) -> Self {
        Self::Db(err)
    }
}

impl From<GuardErr> for TxErr {
    fn from(err: GuardErr) -> Self {
        match err {
            GuardErr::Db(e) => Self::Db(e),
            GuardErr::Api(e) => Self::Api(e),
        }
    }
}

pub(crate) enum ItemOutcome {
    Accepted(u64),
    SkippedRetracted,
    SkippedStale,
    NeedsResync,
    RejectedOversize,
    ConflictFork(String),
}

const COMPACTION_PERMIT_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) async fn read_authenticated_ingest_body(
    state: &AppState,
    mut body: Body,
    max_wire_bytes: usize,
) -> Result<(Bytes, Option<OwnedSemaphorePermit>), ApiError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut permit: Option<OwnedSemaphorePermit> = None;
    loop {
        let next = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
        let Some(frame_res) = next else {
            break;
        };
        let frame = frame_res.map_err(|err| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                format!("ingest request body read error: {err}"),
            )
        })?;
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        let next_len = buf.len().saturating_add(chunk.len());
        if next_len > max_wire_bytes {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                format!("ingest request body exceeds {max_wire_bytes} byte limit"),
            ));
        }
        if permit.is_none() && next_len > LARGE_INGEST_THRESHOLD_BYTES {
            permit = Some(acquire_large_ingest_permit(state).await?);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok((Bytes::from(buf), permit))
}

pub(crate) fn exact_merged_json_bytes(
    existing_bytes: usize,
    base_msg_count: usize,
    base_ev_count: usize,
    msgs_json: Option<&[u8]>,
    evs_json: Option<&[u8]>,
) -> usize {
    let mut total = existing_bytes;
    if let Some(m) = msgs_json {
        let deduct = if base_msg_count == 0 { 2 } else { 1 };
        total = total.saturating_add(m.len()).saturating_sub(deduct);
    }
    if let Some(e) = evs_json {
        let deduct = if base_ev_count == 0 { 2 } else { 1 };
        total = total.saturating_add(e.len()).saturating_sub(deduct);
    }
    total
}

pub(crate) async fn chunks_parity_by_kind(
    tx: &Transaction<'_>,
    project_id: &str,
    session_id: &str,
    expected_msg_chunks: u32,
    expected_ev_chunks: u32,
) -> Result<(bool, bool), tokio_postgres::Error> {
    let row = tx
        .query_one(
            "SELECT
                COUNT(*) FILTER (WHERE kind = 'messages'),
                COALESCE(MIN(chunk_seq) FILTER (WHERE kind = 'messages'), 0),
                COALESCE(MAX(chunk_seq) FILTER (WHERE kind = 'messages'), 0),
                COUNT(*) FILTER (WHERE kind = 'events'),
                COALESCE(MIN(chunk_seq) FILTER (WHERE kind = 'events'), 0),
                COALESCE(MAX(chunk_seq) FILTER (WHERE kind = 'events'), 0)
             FROM session_blob_chunks
             WHERE project_id = $1 AND session_id = $2",
            &[&project_id, &session_id],
        )
        .await?;
    let (m_cnt, m_min, m_max): (i64, i32, i32) = (row.get(0), row.get(1), row.get(2));
    let (e_cnt, e_min, e_max): (i64, i32, i32) = (row.get(3), row.get(4), row.get(5));
    let m_ok = if expected_msg_chunks == 0 {
        m_cnt == 0
    } else {
        m_cnt == i64::from(expected_msg_chunks)
            && m_min == 1
            && i64::from(m_max) == i64::from(expected_msg_chunks)
    };
    let e_ok = if expected_ev_chunks == 0 {
        e_cnt == 0
    } else {
        e_cnt == i64::from(expected_ev_chunks)
            && e_min == 1
            && i64::from(e_max) == i64::from(expected_ev_chunks)
    };
    Ok((m_ok, e_ok))
}

pub(crate) async fn chunks_contiguous(
    tx: &Transaction<'_>,
    project_id: &str,
    session_id: &str,
    expected_msg_chunks: u32,
    expected_ev_chunks: u32,
) -> Result<bool, tokio_postgres::Error> {
    let (m_ok, e_ok) = chunks_parity_by_kind(
        tx,
        project_id,
        session_id,
        expected_msg_chunks,
        expected_ev_chunks,
    )
    .await?;
    Ok(m_ok && e_ok)
}

pub(crate) fn prepare_delta(
    state: &AppState,
    project_id: &str,
    dek: &[u8; 32],
    session: IngestSessionPayload,
    delta: IngestDeltaBase,
    server_now: i64,
) -> Result<PreparedDelta, ApiError> {
    let (_, _, sort_ts_ms) =
        normalize_ingest_timestamps(session.started_at, session.updated_at, server_now);
    let (chains_valid, msg_step_chains, ev_step_chains) = match (
        hex_to_chain(&delta.base_msg_chain),
        hex_to_chain(&delta.base_ev_chain),
    ) {
        (Some(mut cur_m), Some(mut cur_e)) => {
            let mut m_steps = Vec::with_capacity(session.messages.len());
            for (idx, msg) in session.messages.iter().enumerate() {
                cur_m = advance_message_chain(cur_m, std::slice::from_ref(msg));
                m_steps.push((
                    delta.base_message_count.saturating_add(idx + 1),
                    chain_to_hex(cur_m),
                ));
            }
            let mut e_steps = Vec::with_capacity(session.events.len());
            for (idx, ev) in session.events.iter().enumerate() {
                cur_e = advance_event_chain(cur_e, std::slice::from_ref(ev));
                e_steps.push((
                    delta.base_event_count.saturating_add(idx + 1),
                    chain_to_hex(cur_e),
                ));
            }
            let ok = chain_to_hex(cur_m) == delta.expected_msg_chain
                && chain_to_hex(cur_e) == delta.expected_ev_chain;
            (ok, m_steps, e_steps)
        }
        _ => (false, Vec::new(), Vec::new()),
    };
    let msgs_json = if session.messages.is_empty() {
        None
    } else {
        Some(serde_json::to_vec(&session.messages).map_err(ApiError::internal)?)
    };
    let evs_json = if session.events.is_empty() {
        None
    } else {
        Some(serde_json::to_vec(&session.events).map_err(ApiError::internal)?)
    };
    let delta_user_excerpt = session
        .messages
        .iter()
        .filter(|m| m.role.eq_ignore_ascii_case("user"))
        .find_map(|m| clean_preview_text(&m.content, 240));
    let delta_any_excerpt = session
        .messages
        .iter()
        .find_map(|m| clean_preview_text(&m.content, 240));
    let delta_last_reply = session
        .messages
        .iter()
        .rev()
        .filter(|m| m.role.eq_ignore_ascii_case("assistant"))
        .find_map(|m| clean_preview_text(&m.content, 240));
    let display_title = fork_display_title(&session.session_id, &session.title);
    let (blind_hashes, content_blind_hashes, file_hashes, _) = compute_session_index_hashes_split(
        dek,
        &display_title,
        session.summary.as_deref(),
        session.git_branch.as_deref(),
        &session.messages,
        &session.events,
    );
    Ok(PreparedDelta {
        web_url: state.session_web_url(project_id, &session.session_id),
        session_id: session.session_id,
        title: display_title,
        summary: session.summary,
        sort_ts_ms,
        git_branch: session.git_branch,
        head_commit: session.head_commit,
        delta,
        chains_valid,
        msg_step_chains,
        ev_step_chains,
        messages: session.messages,
        events: session.events,
        msgs_json,
        evs_json,
        delta_user_excerpt,
        delta_any_excerpt,
        delta_last_reply,
        blind_hashes,
        content_blind_hashes,
        file_hashes,
    })
}

struct CompactedPayloads {
    enc_header: Vec<u8>,
    enc_msgs: Vec<u8>,
    enc_evs: Vec<u8>,
    blind_hashes: Vec<i64>,
    file_hashes: Vec<i64>,
    tokens_digest: Vec<u8>,
}

enum CompactBlockingOutcome {
    Ready(CompactedPayloads),
    NeedsResync,
    PayloadTooLarge,
    Api(ApiError),
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn compact_session_chunks_in_tx(
    state: &AppState,
    tx: &Transaction<'_>,
    tenant_id: &str,
    project_id: &str,
    session_id: &str,
    dek: &[u8; 32],
    existing_hdr: &EncryptedHeader,
    title: &str,
    summary: Option<&str>,
    git_branch: Option<&str>,
    head_commit: Option<&str>,
    web_url: &str,
    next_updated: Option<i64>,
    next_revision: u64,
    preserve_meta: bool,
    append_messages: &[TeamMessage],
    append_events: &[IngestEventPayload],
    expected_msg_chain: &str,
    expected_ev_chain: &str,
) -> Result<CompactOutcome, tokio_postgres::Error> {
    let blob_row = tx
        .query_opt(
            "SELECT encrypted_messages, encrypted_events FROM sessions
             WHERE project_id = $1 AND session_id = $2",
            &[&project_id, &session_id],
        )
        .await?;
    let Some(blob_row) = blob_row else {
        return Ok(CompactOutcome::NeedsResync);
    };
    let base_msgs: Vec<u8> = blob_row.get(0);
    let base_evs: Vec<u8> = blob_row.get(1);
    let msg_chunks = load_chunks_for_single(tx, project_id, session_id, "messages").await?;
    let ev_chunks = load_chunks_for_single(tx, project_id, session_id, "events").await?;

    let _permit = match tokio::time::timeout(
        COMPACTION_PERMIT_TIMEOUT,
        Arc::clone(&state.compaction_permits).acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(_)) => {
            return Ok(CompactOutcome::Api(ApiError::internal(
                "compaction semaphore closed",
            )));
        }
        Err(_) => {
            return Ok(CompactOutcome::Api(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "db_busy",
                "compaction concurrency limit busy",
            )));
        }
    };

    let dek_copy = Zeroizing::new(*dek);
    let tenant_s = tenant_id.to_string();
    let project_s = project_id.to_string();
    let session_s = session_id.to_string();
    let hdr_clone = existing_hdr.clone();
    let title_s = fork_display_title(session_id, title);
    let summary_s = summary.map(str::to_string);
    let branch_s = git_branch.map(str::to_string);
    let append_m = append_messages.to_vec();
    let append_e = append_events.to_vec();
    let exp_m = expected_msg_chain.to_string();
    let exp_e = expected_ev_chain.to_string();

    let blocking = tokio::task::spawn_blocking(move || {
        let Ok((mut all_msgs, _)) = decrypt_verified_messages(
            &dek_copy,
            &tenant_s,
            &project_s,
            &session_s,
            &hdr_clone,
            &base_msgs,
            &msg_chunks,
        ) else {
            return CompactBlockingOutcome::NeedsResync;
        };
        let Ok((mut all_evs, _)) = decrypt_verified_events(
            &dek_copy, &tenant_s, &project_s, &session_s, &hdr_clone, &base_evs, &ev_chunks,
        ) else {
            return CompactBlockingOutcome::NeedsResync;
        };
        all_msgs.extend(append_m);
        all_evs.extend(append_e);

        let computed_m = chain_to_hex(advance_message_chain([0u8; 32], &all_msgs));
        let computed_e = chain_to_hex(advance_event_chain([0u8; 32], &all_evs));
        if computed_m != exp_m || computed_e != exp_e {
            return CompactBlockingOutcome::NeedsResync;
        }

        let all_msgs_json = match serde_json::to_vec(&all_msgs) {
            Ok(v) => v,
            Err(e) => return CompactBlockingOutcome::Api(ApiError::internal(e)),
        };
        let all_evs_json = match serde_json::to_vec(&all_evs) {
            Ok(v) => v,
            Err(e) => return CompactBlockingOutcome::Api(ApiError::internal(e)),
        };
        let total_uncompressed = all_msgs_json.len().saturating_add(all_evs_json.len());
        if total_uncompressed > MAX_DECOMPRESSED_BLOB_BYTES as usize {
            return CompactBlockingOutcome::PayloadTooLarge;
        }

        let excerpt = if preserve_meta {
            hdr_clone.excerpt.clone().or_else(|| {
                summary_s
                    .as_deref()
                    .and_then(|s| clean_preview_text(s, 240))
            })
        } else {
            summary_s
                .as_deref()
                .and_then(|s| clean_preview_text(s, 240))
        }
        .or_else(|| {
            all_msgs
                .iter()
                .filter(|m| m.role.eq_ignore_ascii_case("user"))
                .find_map(|m| clean_preview_text(&m.content, 240))
        })
        .or_else(|| {
            all_msgs
                .iter()
                .find_map(|m| clean_preview_text(&m.content, 240))
        });
        let last_reply_excerpt = all_msgs
            .iter()
            .rev()
            .filter(|m| m.role.eq_ignore_ascii_case("assistant"))
            .find_map(|m| clean_preview_text(&m.content, 240));
        let compacted_hdr = EncryptedHeader {
            title: title_s.clone(),
            excerpt,
            summary: summary_s.clone(),
            last_reply_excerpt,
            message_count: Some(all_msgs.len()),
            event_count: Some(all_evs.len()),
            msg_chain: Some(computed_m),
            ev_chain: Some(computed_e),
            msg_chunk_count: 0,
            ev_chunk_count: 0,
            uncompressed_bytes: Some(total_uncompressed),
            revision: next_revision,
            rewind_floor_ts_ms: hdr_clone.rewind_floor_ts_ms,
            abandoned_msg_prefixes: hdr_clone.abandoned_msg_prefixes.clone(),
            abandoned_ev_prefixes: hdr_clone.abandoned_ev_prefixes.clone(),
        };
        let hdr_json = match serde_json::to_vec(&compacted_hdr) {
            Ok(v) => v,
            Err(e) => return CompactBlockingOutcome::Api(ApiError::internal(e)),
        };
        let enc_header = match encrypt_blob(
            &dek_copy,
            &session_aad(&tenant_s, &project_s, &session_s, "header"),
            &hdr_json,
        ) {
            Ok(v) => v,
            Err(e) => return CompactBlockingOutcome::Api(map_encrypt_err(e)),
        };
        let enc_msgs = match encrypt_blob(
            &dek_copy,
            &session_aad(&tenant_s, &project_s, &session_s, "messages"),
            &all_msgs_json,
        ) {
            Ok(v) => v,
            Err(e) => return CompactBlockingOutcome::Api(map_encrypt_err(e)),
        };
        let enc_evs = match encrypt_blob(
            &dek_copy,
            &session_aad(&tenant_s, &project_s, &session_s, "events"),
            &all_evs_json,
        ) {
            Ok(v) => v,
            Err(e) => return CompactBlockingOutcome::Api(map_encrypt_err(e)),
        };
        let (blind_hashes, file_hashes, tokens_digest) = compute_session_index_hashes(
            &dek_copy,
            &title_s,
            summary_s.as_deref(),
            branch_s.as_deref(),
            &all_msgs,
            &all_evs,
        );
        CompactBlockingOutcome::Ready(CompactedPayloads {
            enc_header,
            enc_msgs,
            enc_evs,
            blind_hashes,
            file_hashes,
            tokens_digest,
        })
    })
    .await;

    let payloads = match blocking {
        Ok(CompactBlockingOutcome::Ready(p)) => p,
        Ok(CompactBlockingOutcome::NeedsResync) => return Ok(CompactOutcome::NeedsResync),
        Ok(CompactBlockingOutcome::PayloadTooLarge) => return Ok(CompactOutcome::PayloadTooLarge),
        Ok(CompactBlockingOutcome::Api(err)) => return Ok(CompactOutcome::Api(err)),
        Err(err) => return Ok(CompactOutcome::Api(ApiError::internal(err))),
    };

    let persisted = tx
        .query_opt(
            "UPDATE sessions
             SET updated_at = $3,
                 git_branch = $4,
                 head_commit = $5,
                 web_url = $6,
                 encrypted_header = $7,
                 encrypted_messages = $8,
                 encrypted_events = $9
             WHERE project_id = $1 AND session_id = $2 AND retract_state = 'active'
             RETURNING started_at, updated_at, source",
            &[
                &project_id,
                &session_id,
                &next_updated,
                &git_branch,
                &head_commit,
                &Some(web_url),
                &payloads.enc_header,
                &payloads.enc_msgs,
                &payloads.enc_evs,
            ],
        )
        .await?;
    let Some(persisted) = persisted else {
        return Ok(CompactOutcome::Skipped);
    };
    tx.execute(
        "DELETE FROM session_blob_chunks WHERE project_id = $1 AND session_id = $2",
        &[&project_id, &session_id],
    )
    .await?;
    let p_started: i64 = persisted.get(0);
    let p_updated: Option<i64> = persisted.get(1);
    let p_source: String = persisted.get(2);
    upsert_search_meta(tx, project_id, session_id, p_started, p_updated, &p_source).await?;
    upsert_search_index(
        tx,
        project_id,
        session_id,
        &payloads.tokens_digest,
        &payloads.blind_hashes,
        &payloads.file_hashes,
    )
    .await?;
    Ok(CompactOutcome::Accepted)
}
