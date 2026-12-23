use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use serde::de::DeserializeOwned;
use team_proto::api::IngestEventPayload;
use team_proto::federation::TeamMessage;
use tokio_postgres::Transaction;
use zeroize::Zeroizing;

use crate::crypto::{MAX_DECOMPRESSED_BLOB_BYTES, decrypt_blob, encrypt_blob, session_aad};
use crate::ingest_conflict::{
    build_stored_prefix_chains, classify_non_cas_divergence, content_leaf_fork_id,
};
use crate::ingest_guard::OverwriteDecision;
use crate::ingest_lock::{
    EncryptedHeader, LARGE_INGEST_THRESHOLD_BYTES, PreparedSession, clean_preview_text,
    compute_session_index_hashes, map_encrypt_err,
};
use crate::session_chunks::{
    decrypt_verified_events, decrypt_verified_messages, load_chunks_for_single,
    merge_search_index_union, session_chunk_aad, upsert_search_index, upsert_search_meta,
};
pub(crate) use crate::session_chunks::{has_stored_chunks_by_kind, session_has_conflict_forks};
use crate::state::{ApiError, AppState};

const HEALTH_CHECK_PERMIT_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct VerifiedBasePreview {
    pub(crate) user_excerpt: Option<String>,
    pub(crate) any_excerpt: Option<String>,
    pub(crate) last_reply_excerpt: Option<String>,
    pub(crate) actual_uncompressed_bytes: usize,
    pub(crate) recomputed_index: Option<(Vec<i64>, Vec<i64>, Vec<u8>)>,
}

pub(crate) struct IndexRecomputeMeta<'a> {
    pub(crate) title: &'a str,
    pub(crate) summary: Option<&'a str>,
    pub(crate) git_branch: Option<&'a str>,
    pub(crate) append_msgs: &'a [TeamMessage],
    pub(crate) append_evs: &'a [IngestEventPayload],
}

#[allow(clippy::too_many_arguments)]
fn verify_blobs_sync(
    dek: &[u8; 32],
    tenant_id: &str,
    project_id: &str,
    session_id: &str,
    existing_hdr: &EncryptedHeader,
    base_msgs: &[u8],
    msg_chunks: &[(i32, Vec<u8>)],
    base_evs: &[u8],
    ev_chunks: &[(i32, Vec<u8>)],
    recompute: Option<IndexRecomputeMeta<'_>>,
) -> Option<VerifiedBasePreview> {
    let (mut msgs, msg_bytes) = decrypt_verified_messages(
        dek,
        tenant_id,
        project_id,
        session_id,
        existing_hdr,
        base_msgs,
        msg_chunks,
    )
    .ok()?;
    let (mut evs, ev_bytes) = decrypt_verified_events(
        dek,
        tenant_id,
        project_id,
        session_id,
        existing_hdr,
        base_evs,
        ev_chunks,
    )
    .ok()?;
    let user_excerpt = msgs
        .iter()
        .filter(|m| m.role.eq_ignore_ascii_case("user"))
        .find_map(|m| clean_preview_text(&m.content, 240));
    let any_excerpt = msgs
        .iter()
        .find_map(|m| clean_preview_text(&m.content, 240));
    let last_reply_excerpt = msgs
        .iter()
        .rev()
        .filter(|m| m.role.eq_ignore_ascii_case("assistant"))
        .find_map(|m| clean_preview_text(&m.content, 240));
    let recomputed_index = recompute.map(|meta| {
        msgs.extend_from_slice(meta.append_msgs);
        evs.extend_from_slice(meta.append_evs);
        compute_session_index_hashes(dek, meta.title, meta.summary, meta.git_branch, &msgs, &evs)
    });
    Some(VerifiedBasePreview {
        user_excerpt,
        any_excerpt,
        last_reply_excerpt,
        actual_uncompressed_bytes: msg_bytes.saturating_add(ev_bytes),
        recomputed_index,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_stored_blobs_healthy(
    state: &AppState,
    tx: &Transaction<'_>,
    tenant_id: &str,
    project_id: &str,
    session_id: &str,
    dek: &[u8; 32],
    existing_hdr: &EncryptedHeader,
    recompute: Option<IndexRecomputeMeta<'_>>,
) -> Result<Option<VerifiedBasePreview>, ApiError> {
    if existing_hdr.message_count.is_none()
        || existing_hdr.event_count.is_none()
        || existing_hdr.msg_chain.is_none()
        || existing_hdr.ev_chain.is_none()
    {
        return Ok(None);
    }
    let blob_row = tx
        .query_opt(
            "SELECT encrypted_messages, encrypted_events FROM sessions
             WHERE project_id = $1 AND session_id = $2",
            &[&project_id, &session_id],
        )
        .await
        .map_err(ApiError::internal)?;
    let Some(blob_row) = blob_row else {
        return Ok(None);
    };
    let base_msgs: Vec<u8> = blob_row.get(0);
    let base_evs: Vec<u8> = blob_row.get(1);
    let msg_chunks = load_chunks_for_single(tx, project_id, session_id, "messages")
        .await
        .map_err(ApiError::internal)?;
    let ev_chunks = load_chunks_for_single(tx, project_id, session_id, "events")
        .await
        .map_err(ApiError::internal)?;
    if msg_chunks.len() != existing_hdr.msg_chunk_count as usize
        || ev_chunks.len() != existing_hdr.ev_chunk_count as usize
        || msg_chunks
            .iter()
            .enumerate()
            .any(|(i, (seq, _))| *seq != (i as i32) + 1)
        || ev_chunks
            .iter()
            .enumerate()
            .any(|(i, (seq, _))| *seq != (i as i32) + 1)
    {
        return Ok(None);
    }

    let enc_bytes = base_msgs
        .len()
        .saturating_add(base_evs.len())
        .saturating_add(msg_chunks.iter().map(|(_, p)| p.len()).sum::<usize>())
        .saturating_add(ev_chunks.iter().map(|(_, p)| p.len()).sum::<usize>());
    let is_large = existing_hdr.uncompressed_bytes.unwrap_or(0) > LARGE_INGEST_THRESHOLD_BYTES
        || enc_bytes > LARGE_INGEST_THRESHOLD_BYTES / 4;
    if !is_large {
        return Ok(verify_blobs_sync(
            dek,
            tenant_id,
            project_id,
            session_id,
            existing_hdr,
            &base_msgs,
            &msg_chunks,
            &base_evs,
            &ev_chunks,
            recompute,
        ));
    }

    let _permit = match tokio::time::timeout(
        HEALTH_CHECK_PERMIT_TIMEOUT,
        Arc::clone(&state.compaction_permits).acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(_)) => return Err(ApiError::internal("compaction semaphore closed")),
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "db_busy",
                "compaction concurrency limit busy",
            ));
        }
    };
    let dek_copy = Zeroizing::new(*dek);
    let tid = tenant_id.to_string();
    let pid = project_id.to_string();
    let sid = session_id.to_string();
    let hdr_clone = existing_hdr.clone();
    let owned_meta = recompute.map(|m| {
        (
            m.title.to_string(),
            m.summary.map(str::to_string),
            m.git_branch.map(str::to_string),
            m.append_msgs.to_vec(),
            m.append_evs.to_vec(),
        )
    });
    tokio::task::spawn_blocking(move || {
        let meta_ref = owned_meta
            .as_ref()
            .map(|(t, s, b, am, ae)| IndexRecomputeMeta {
                title: t.as_str(),
                summary: s.as_deref(),
                git_branch: b.as_deref(),
                append_msgs: am.as_slice(),
                append_evs: ae.as_slice(),
            });
        verify_blobs_sync(
            &dek_copy,
            &tid,
            &pid,
            &sid,
            &hdr_clone,
            &base_msgs,
            &msg_chunks,
            &base_evs,
            &ev_chunks,
            meta_ref,
        )
    })
    .await
    .map_err(ApiError::internal)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_healed_header_preserving_meta(
    dek: &[u8; 32],
    tenant_id: &str,
    project_id: &str,
    item: &PreparedSession,
    existing_hdr: Option<&EncryptedHeader>,
    preserve_meta: bool,
    next_revision: u64,
) -> Result<Option<Vec<u8>>, ApiError> {
    let mut merged = item.header.clone();
    if let Some(eh) = existing_hdr {
        if preserve_meta {
            merged.title = eh.title.clone();
            merged.summary = eh.summary.clone();
            merged.excerpt = eh.excerpt.clone().or_else(|| item.header.excerpt.clone());
            let grew_msgs = item.message_count > eh.message_count.unwrap_or(0);
            merged.last_reply_excerpt = if grew_msgs {
                item.header
                    .last_reply_excerpt
                    .clone()
                    .or_else(|| eh.last_reply_excerpt.clone())
            } else {
                eh.last_reply_excerpt
                    .clone()
                    .or_else(|| item.header.last_reply_excerpt.clone())
            };
        }
        merged.rewind_floor_ts_ms = eh.rewind_floor_ts_ms;
        merged.abandoned_msg_prefixes = eh.abandoned_msg_prefixes.clone();
        merged.abandoned_ev_prefixes = eh.abandoned_ev_prefixes.clone();
    }
    merged.msg_chunk_count = 0;
    merged.ev_chunk_count = 0;
    merged.message_count = Some(item.message_count);
    merged.event_count = Some(item.event_count);
    merged.msg_chain = Some(item.msg_chain.clone());
    merged.ev_chain = Some(item.ev_chain.clone());
    merged.uncompressed_bytes = item.header.uncompressed_bytes;
    merged.revision = next_revision;
    let json = serde_json::to_vec(&merged).map_err(ApiError::internal)?;
    let enc = encrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, &item.session_id, "header"),
        &json,
    )
    .map_err(map_encrypt_err)?;
    Ok(Some(enc))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_full_session_row(
    tx: &Transaction<'_>,
    tenant_id: &str,
    project_id: &str,
    user_id: &str,
    user_email: &str,
    ingested_at: i64,
    item: &PreparedSession,
    effective_updated: Option<i64>,
    override_enc_header: Option<&[u8]>,
    preserve_meta: bool,
) -> Result<bool, tokio_postgres::Error> {
    let enc_header_ref: &[u8] = override_enc_header.unwrap_or(&item.enc_header);
    let persisted_row = tx
        .query_opt(
            "INSERT INTO sessions (
                session_id, project_id, tenant_id, author_user_id, author_label,
                source, source_id, started_at, updated_at, git_branch, head_commit,
                is_merged_pr, outcome_badge, web_url, retract_state,
                encrypted_header, encrypted_messages, encrypted_events, ingested_at_ms
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9, $10, $11,
                $12, $13, $14, 'active',
                $15, $16, $17, $18
            )
            ON CONFLICT (project_id, session_id) DO UPDATE SET
                updated_at = EXCLUDED.updated_at,
                git_branch = CASE WHEN $19 THEN sessions.git_branch ELSE EXCLUDED.git_branch END,
                head_commit = CASE WHEN $19 THEN sessions.head_commit ELSE EXCLUDED.head_commit END,
                web_url = CASE WHEN $19 THEN COALESCE(sessions.web_url, EXCLUDED.web_url) ELSE EXCLUDED.web_url END,
                encrypted_header = EXCLUDED.encrypted_header,
                encrypted_messages = EXCLUDED.encrypted_messages,
                encrypted_events = EXCLUDED.encrypted_events
            WHERE sessions.retract_state = 'active'
            RETURNING started_at, updated_at, source",
            &[
                &item.session_id,
                &project_id,
                &tenant_id,
                &user_id,
                &user_email,
                &item.source,
                &item.source_id,
                &item.started_at,
                &effective_updated,
                &item.git_branch,
                &item.head_commit,
                &false,
                &None::<String>,
                &Some(item.web_url.as_str()),
                &enc_header_ref,
                &item.enc_messages,
                &item.enc_events,
                &ingested_at,
                &preserve_meta,
            ],
        )
        .await?;
    let Some(persisted) = persisted_row else {
        return Ok(false);
    };
    tx.execute(
        "DELETE FROM session_blob_chunks WHERE project_id = $1 AND session_id = $2",
        &[&project_id, &item.session_id],
    )
    .await?;
    let p_started: i64 = persisted.get(0);
    let p_updated: Option<i64> = persisted.get(1);
    let p_source: String = persisted.get(2);
    upsert_search_meta(
        tx,
        project_id,
        &item.session_id,
        p_started,
        p_updated,
        &p_source,
    )
    .await?;
    if preserve_meta {
        merge_search_index_union(
            tx,
            project_id,
            &item.session_id,
            &item.content_blind_hashes,
            &item.file_hashes,
        )
        .await?;
    } else {
        upsert_search_index(
            tx,
            project_id,
            &item.session_id,
            &item.tokens_digest,
            &item.blind_hashes,
            &item.file_hashes,
        )
        .await?;
    }
    Ok(true)
}

pub(crate) fn fork_for_partial_corruption(
    dec_msgs: Option<&[TeamMessage]>,
    dec_evs: Option<&[IngestEventPayload]>,
    has_msg_chunks: bool,
    has_ev_chunks: bool,
    item: &PreparedSession,
    hdr: &EncryptedHeader,
) -> OverwriteDecision {
    let sm_prefixes = dec_msgs.map(|m| build_stored_prefix_chains(m, &[]).0);
    let se_prefixes = dec_evs.map(|e| build_stored_prefix_chains(&[], e).1);
    let msg_covered = match &sm_prefixes {
        Some(mp) => {
            (item.message_count < mp.len()
                && item.msg_prefix_chains[item.message_count] == mp[item.message_count])
                || hdr
                    .abandoned_msg_prefixes
                    .iter()
                    .any(|(l, h)| *l == item.message_count && h == &item.msg_chain)
        }
        None => {
            item.message_count == 0
                || (!has_msg_chunks
                    && hdr
                        .abandoned_msg_prefixes
                        .iter()
                        .any(|(l, h)| *l == item.message_count && h == &item.msg_chain))
        }
    };
    let ev_covered = match &se_prefixes {
        Some(ep) => {
            (item.event_count < ep.len()
                && item.ev_prefix_chains[item.event_count] == ep[item.event_count])
                || hdr
                    .abandoned_ev_prefixes
                    .iter()
                    .any(|(l, h)| *l == item.event_count && h == &item.ev_chain)
        }
        None => {
            item.event_count == 0
                || (!has_ev_chunks
                    && hdr
                        .abandoned_ev_prefixes
                        .iter()
                        .any(|(l, h)| *l == item.event_count && h == &item.ev_chain))
        }
    };
    if msg_covered && ev_covered {
        return OverwriteDecision::SkipStale;
    }
    let fallback_zero = [[0u8; 32]];
    let fork_sid = classify_non_cas_divergence(
        sm_prefixes.as_deref().unwrap_or(&fallback_zero),
        se_prefixes.as_deref().unwrap_or(&fallback_zero),
        item,
    )
    .unwrap_or_else(|| content_leaf_fork_id(item));
    OverwriteDecision::ConflictFork(fork_sid)
}

pub(crate) struct StoredKindLoad<T> {
    pub(crate) complete: Option<Vec<T>>,
    pub(crate) readable_prefix: Option<Vec<T>>,
    pub(crate) has_chunks_after_failure: bool,
}

pub(crate) type StoredBlobs = (
    StoredKindLoad<TeamMessage>,
    StoredKindLoad<IngestEventPayload>,
);

fn fail_load<T>(
    readable_prefix: Option<Vec<T>>,
    has_chunks_after_failure: bool,
) -> StoredKindLoad<T> {
    StoredKindLoad {
        complete: None,
        readable_prefix,
        has_chunks_after_failure,
    }
}

#[allow(clippy::too_many_arguments)]
fn assemble_kind_with_prefix<T: DeserializeOwned>(
    dek: &[u8; 32],
    tenant_id: &str,
    project_id: &str,
    session_id: &str,
    kind: &str,
    base_blob: &[u8],
    chunks: &[(i32, Vec<u8>)],
) -> StoredKindLoad<T> {
    let Ok(base_plain) = decrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, session_id, kind),
        base_blob,
    ) else {
        return fail_load(None, !chunks.is_empty());
    };
    let mut total_bytes = base_plain.len();
    if total_bytes > MAX_DECOMPRESSED_BLOB_BYTES as usize {
        return fail_load(None, !chunks.is_empty());
    }
    let Ok(mut items) = serde_json::from_slice::<Vec<T>>(&base_plain) else {
        return fail_load(None, !chunks.is_empty());
    };
    drop(base_plain);
    for (idx, (seq, payload)) in chunks.iter().enumerate() {
        let more = idx + 1 < chunks.len();
        let Ok(expected_seq) = i32::try_from(idx + 1) else {
            return fail_load(Some(items), more);
        };
        if *seq != expected_seq {
            return fail_load(Some(items), true);
        }
        let Ok(chunk_plain) = decrypt_blob(
            dek,
            &session_chunk_aad(tenant_id, project_id, session_id, kind, *seq),
            payload,
        ) else {
            return fail_load(Some(items), more);
        };
        if total_bytes
            .saturating_add(chunk_plain.len())
            .saturating_sub(2)
            > MAX_DECOMPRESSED_BLOB_BYTES as usize
        {
            return fail_load(Some(items), more);
        }
        let Ok(mut delta_items) = serde_json::from_slice::<Vec<T>>(&chunk_plain) else {
            return fail_load(Some(items), more);
        };
        let deduct = if delta_items.is_empty() {
            chunk_plain.len()
        } else if items.is_empty() {
            2
        } else {
            1
        };
        total_bytes = total_bytes
            .saturating_add(chunk_plain.len())
            .saturating_sub(deduct);
        drop(chunk_plain);
        if total_bytes > MAX_DECOMPRESSED_BLOB_BYTES as usize {
            return fail_load(Some(items), more);
        }
        items.append(&mut delta_items);
    }
    StoredKindLoad {
        complete: Some(items),
        readable_prefix: None,
        has_chunks_after_failure: false,
    }
}

pub(crate) async fn load_stored_blobs_independently(
    tx: &Transaction<'_>,
    tenant_id: &str,
    project_id: &str,
    dek: &[u8; 32],
    session_id: &str,
) -> Result<StoredBlobs, tokio_postgres::Error> {
    let Some(blob_row) = tx
        .query_opt(
            "SELECT encrypted_messages, encrypted_events
             FROM sessions
             WHERE project_id = $1 AND session_id = $2",
            &[&project_id, &session_id],
        )
        .await?
    else {
        return Ok((fail_load(None, false), fail_load(None, false)));
    };
    let enc_msgs: Vec<u8> = blob_row.get(0);
    let enc_evs: Vec<u8> = blob_row.get(1);
    let msg_chunks = load_chunks_for_single(tx, project_id, session_id, "messages").await?;
    let ev_chunks = load_chunks_for_single(tx, project_id, session_id, "events").await?;
    let msgs = assemble_kind_with_prefix::<TeamMessage>(
        dek,
        tenant_id,
        project_id,
        session_id,
        "messages",
        &enc_msgs,
        &msg_chunks,
    );
    let evs = assemble_kind_with_prefix::<IngestEventPayload>(
        dek, tenant_id, project_id, session_id, "events", &enc_evs, &ev_chunks,
    );
    Ok((msgs, evs))
}
