use team_proto::api::IngestReplaceBase;
use tokio_postgres::Transaction;

use crate::crypto::{MAX_DECOMPRESSED_BLOB_BYTES, decrypt_blob, encrypt_blob, session_aad};
pub(crate) use crate::ingest_compact::{ItemOutcome, PreparedDelta, TxErr};
use crate::ingest_compact::{
    chunks_contiguous, compact_session_chunks_in_tx, exact_merged_json_bytes,
};
use crate::ingest_conflict::{unverified_fork_id, verify_base_session_access};
use crate::ingest_guard::{OverwriteDecision, evaluate_full_overwrite_guard};
use crate::ingest_heal::{
    IndexRecomputeMeta, persist_full_session_row, verify_stored_blobs_healthy,
};
use crate::ingest_lock::{EncryptedHeader, PreparedSession, clean_preview_text, map_encrypt_err};
use crate::lineage_score::to_epoch_ms;
use crate::merged_guard::{MergedGuardVerdict, evaluate_merged_guard_in_tx};
use crate::session_chunks::{
    CompactOutcome, MAX_DELTA_CHUNKS, merge_search_index_union, session_chunk_aad,
    upsert_search_index, upsert_search_meta,
};
use crate::state::{ApiError, AppState};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn apply_full_item(
    tx: &Transaction<'_>,
    tenant_id: &str,
    project_id: &str,
    user_id: &str,
    user_email: &str,
    is_owner_or_maintainer: bool,
    dek: &[u8; 32],
    ingested_at: i64,
    item: &PreparedSession,
    replace_base: Option<&IngestReplaceBase>,
) -> Result<ItemOutcome, TxErr> {
    if let Some(early) = verify_base_session_access(
        tx,
        tenant_id,
        project_id,
        &item.session_id,
        user_id,
        is_owner_or_maintainer,
        dek,
    )
    .await?
    {
        return Ok(early);
    }
    let existing = tx
        .query_opt(
            "SELECT author_user_id, retract_state, is_merged_pr, started_at, updated_at, encrypted_header
             FROM sessions
             WHERE project_id = $1 AND session_id = $2 FOR UPDATE",
            &[&project_id, &item.session_id],
        )
        .await?;
    let mut effective_updated = item.updated_at;
    let mut override_enc_header: Option<Vec<u8>> = None;
    let mut effective_revision = 0u64;
    let mut preserve_meta = false;
    if let Some(row) = existing {
        let author_user_id: Option<String> = row.get(0);
        let retract_state: String = row.get(1);
        let existing_is_merged_pr: bool = row.get(2);
        let existing_started_at: i64 = row.get(3);
        let existing_updated_at: Option<i64> = row.get(4);
        let existing_enc_header: Vec<u8> = row.get(5);
        if retract_state != "active" {
            return Ok(ItemOutcome::SkippedRetracted);
        }
        if author_user_id.as_deref() != Some(user_id) && !is_owner_or_maintainer {
            return Err(TxErr::Forbidden);
        }
        if !is_owner_or_maintainer {
            match evaluate_merged_guard_in_tx(
                tx,
                tenant_id,
                project_id,
                &item.session_id,
                existing_is_merged_pr,
                Some(dek),
                false,
            )
            .await?
            {
                MergedGuardVerdict::ConfirmedMerged => return Ok(ItemOutcome::SkippedRetracted),
                MergedGuardVerdict::Unverified => {
                    return Ok(ItemOutcome::ConflictFork(unverified_fork_id(item)));
                }
                MergedGuardVerdict::NotMerged => {}
            }
        }
        match evaluate_full_overwrite_guard(
            tx,
            tenant_id,
            project_id,
            dek,
            existing_started_at,
            existing_updated_at,
            &existing_enc_header,
            item,
            replace_base,
            true,
        )
        .await?
        {
            OverwriteDecision::Accept {
                effective_updated_at,
                override_enc_header: ov,
                new_revision,
                preserve_meta: pm,
            } => {
                effective_updated = effective_updated_at;
                override_enc_header = ov;
                effective_revision = new_revision;
                preserve_meta = pm;
            }
            OverwriteDecision::AlreadyCurrent {
                update_meta: false,
                new_revision,
                ..
            } => {
                return Ok(ItemOutcome::Accepted(new_revision));
            }
            OverwriteDecision::AlreadyCurrent {
                update_meta: true,
                preserve_meta: pm,
                effective_updated_at,
                override_enc_header: ov,
                new_revision,
            } => {
                effective_updated = effective_updated_at;
                override_enc_header = ov;
                effective_revision = new_revision;
                preserve_meta = pm;
            }
            OverwriteDecision::ConflictFork(fork_sid) => {
                return Ok(ItemOutcome::ConflictFork(fork_sid));
            }
            OverwriteDecision::SkipStale => {
                return Ok(ItemOutcome::SkippedStale);
            }
        }
    }

    if !persist_full_session_row(
        tx,
        tenant_id,
        project_id,
        user_id,
        user_email,
        ingested_at,
        item,
        effective_updated,
        override_enc_header.as_deref(),
        preserve_meta,
    )
    .await?
    {
        return Ok(ItemOutcome::SkippedRetracted);
    }
    Ok(ItemOutcome::Accepted(effective_revision))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn apply_delta_item(
    state: &AppState,
    tx: &Transaction<'_>,
    tenant_id: &str,
    project_id: &str,
    user_id: &str,
    is_owner_or_maintainer: bool,
    dek: &[u8; 32],
    item: &PreparedDelta,
) -> Result<ItemOutcome, TxErr> {
    if !state.allow_v2_chunks {
        return Ok(ItemOutcome::NeedsResync);
    }
    if let Some(early) = verify_base_session_access(
        tx,
        tenant_id,
        project_id,
        &item.session_id,
        user_id,
        is_owner_or_maintainer,
        dek,
    )
    .await?
    {
        return Ok(early);
    }
    let existing = tx
        .query_opt(
            "SELECT author_user_id, retract_state, is_merged_pr, started_at, updated_at, encrypted_header, git_branch, head_commit
             FROM sessions
             WHERE project_id = $1 AND session_id = $2 FOR UPDATE",
            &[&project_id, &item.session_id],
        )
        .await?;
    let Some(row) = existing else {
        return Ok(ItemOutcome::NeedsResync);
    };
    let author_user_id: Option<String> = row.get(0);
    let retract_state: String = row.get(1);
    let existing_is_merged_pr: bool = row.get(2);
    let existing_started_at: i64 = row.get(3);
    let existing_updated_at: Option<i64> = row.get(4);
    let existing_enc_header: Vec<u8> = row.get(5);
    let existing_git_branch: Option<String> = row.get(6);
    let existing_head_commit: Option<String> = row.get(7);
    if retract_state != "active" {
        return Ok(ItemOutcome::SkippedRetracted);
    }
    if author_user_id.as_deref() != Some(user_id) && !is_owner_or_maintainer {
        return Err(TxErr::Forbidden);
    }
    if !is_owner_or_maintainer {
        match evaluate_merged_guard_in_tx(
            tx,
            tenant_id,
            project_id,
            &item.session_id,
            existing_is_merged_pr,
            Some(dek),
            false,
        )
        .await?
        {
            MergedGuardVerdict::ConfirmedMerged => return Ok(ItemOutcome::SkippedRetracted),
            MergedGuardVerdict::Unverified => return Ok(ItemOutcome::NeedsResync),
            MergedGuardVerdict::NotMerged => {}
        }
    }

    let Ok(hdr_bytes) = decrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, &item.session_id, "header"),
        &existing_enc_header,
    ) else {
        return Ok(ItemOutcome::NeedsResync);
    };
    let Ok(existing_hdr) = serde_json::from_slice::<EncryptedHeader>(&hdr_bytes) else {
        return Ok(ItemOutcome::NeedsResync);
    };
    if !chunks_contiguous(
        tx,
        project_id,
        &item.session_id,
        existing_hdr.msg_chunk_count,
        existing_hdr.ev_chunk_count,
    )
    .await?
    {
        return Ok(ItemOutcome::NeedsResync);
    }

    let total_msgs = item
        .delta
        .base_message_count
        .saturating_add(item.messages.len());
    let total_evs = item
        .delta
        .base_event_count
        .saturating_add(item.events.len());
    let existing_ts = to_epoch_ms(existing_updated_at.unwrap_or(existing_started_at));

    let base_matches = item.chains_valid
        && existing_hdr.message_count == Some(item.delta.base_message_count)
        && existing_hdr.event_count == Some(item.delta.base_event_count)
        && existing_hdr.msg_chain.as_deref() == Some(item.delta.base_msg_chain.as_str())
        && existing_hdr.ev_chain.as_deref() == Some(item.delta.base_ev_chain.as_str());
    if !base_matches {
        let already_applied = item.chains_valid
            && existing_hdr.message_count == Some(total_msgs)
            && existing_hdr.event_count == Some(total_evs)
            && existing_hdr.msg_chain.as_deref() == Some(item.delta.expected_msg_chain.as_str())
            && existing_hdr.ev_chain.as_deref() == Some(item.delta.expected_ev_chain.as_str());
        if already_applied {
            if verify_stored_blobs_healthy(
                state,
                tx,
                tenant_id,
                project_id,
                &item.session_id,
                dek,
                &existing_hdr,
                None,
            )
            .await
            .map_err(TxErr::Api)?
            .is_none()
            {
                return Ok(ItemOutcome::NeedsResync);
            }
            return Ok(ItemOutcome::Accepted(existing_hdr.revision));
        }
        return Ok(ItemOutcome::NeedsResync);
    }
    let hits_abandoned = item
        .msg_step_chains
        .iter()
        .any(|entry| existing_hdr.abandoned_msg_prefixes.contains(entry))
        || item
            .ev_step_chains
            .iter()
            .any(|entry| existing_hdr.abandoned_ev_prefixes.contains(entry));
    if hits_abandoned {
        let final_msg_old = item.messages.is_empty()
            || existing_hdr
                .abandoned_msg_prefixes
                .iter()
                .any(|(l, h)| *l == total_msgs && h == &item.delta.expected_msg_chain);
        let final_ev_old = item.events.is_empty()
            || existing_hdr
                .abandoned_ev_prefixes
                .iter()
                .any(|(l, h)| *l == total_evs && h == &item.delta.expected_ev_chain);
        if final_msg_old && final_ev_old {
            return Ok(ItemOutcome::SkippedStale);
        }
        return Ok(ItemOutcome::NeedsResync);
    }
    if item.messages.is_empty()
        && item.events.is_empty()
        && (item.sort_ts_ms < existing_ts
            || existing_hdr
                .rewind_floor_ts_ms
                .is_some_and(|f| item.sort_ts_ms <= f))
    {
        if verify_stored_blobs_healthy(
            state,
            tx,
            tenant_id,
            project_id,
            &item.session_id,
            dek,
            &existing_hdr,
            None,
        )
        .await
        .map_err(TxErr::Api)?
        .is_none()
        {
            return Ok(ItemOutcome::NeedsResync);
        }
        return Ok(ItemOutcome::Accepted(existing_hdr.revision));
    }

    let Some(existing_bytes) = existing_hdr.uncompressed_bytes else {
        return Ok(ItemOutcome::NeedsResync);
    };
    let new_uncompressed = exact_merged_json_bytes(
        existing_bytes,
        item.delta.base_message_count,
        item.delta.base_event_count,
        item.msgs_json.as_deref(),
        item.evs_json.as_deref(),
    );
    if new_uncompressed > MAX_DECOMPRESSED_BLOB_BYTES as usize {
        return Ok(ItemOutcome::RejectedOversize);
    }

    let next_msg_chunks = existing_hdr
        .msg_chunk_count
        .saturating_add(u32::from(item.msgs_json.is_some()));
    let next_ev_chunks = existing_hdr
        .ev_chunk_count
        .saturating_add(u32::from(item.evs_json.is_some()));
    let next_updated = Some(existing_ts.max(item.sort_ts_ms));
    let next_revision = existing_hdr.revision.saturating_add(1);
    let preserve_meta = item.sort_ts_ms < existing_ts;
    let eff_title = if preserve_meta {
        existing_hdr.title.as_str()
    } else {
        item.title.as_str()
    };
    let eff_summary = if preserve_meta {
        existing_hdr.summary.as_deref()
    } else {
        item.summary.as_deref()
    };
    let eff_git_branch = if preserve_meta {
        existing_git_branch.as_deref()
    } else {
        item.git_branch.as_deref()
    };
    let eff_head_commit = if preserve_meta {
        existing_head_commit.as_deref()
    } else {
        item.head_commit.as_deref()
    };

    if next_msg_chunks > MAX_DELTA_CHUNKS || next_ev_chunks > MAX_DELTA_CHUNKS {
        return match compact_session_chunks_in_tx(
            state,
            tx,
            tenant_id,
            project_id,
            &item.session_id,
            dek,
            &existing_hdr,
            eff_title,
            eff_summary,
            eff_git_branch,
            eff_head_commit,
            &item.web_url,
            next_updated,
            next_revision,
            preserve_meta,
            &item.messages,
            &item.events,
            &item.delta.expected_msg_chain,
            &item.delta.expected_ev_chain,
        )
        .await?
        {
            CompactOutcome::Accepted => Ok(ItemOutcome::Accepted(next_revision)),
            CompactOutcome::Skipped => Ok(ItemOutcome::SkippedRetracted),
            CompactOutcome::NeedsResync => Ok(ItemOutcome::NeedsResync),
            CompactOutcome::PayloadTooLarge => Ok(ItemOutcome::RejectedOversize),
            CompactOutcome::Api(err) => Err(TxErr::Api(err)),
        };
    }

    let meta_changed = eff_title != existing_hdr.title.as_str()
        || eff_summary != existing_hdr.summary.as_deref()
        || eff_git_branch != existing_git_branch.as_deref();
    let recompute = meta_changed.then_some(IndexRecomputeMeta {
        title: eff_title,
        summary: eff_summary,
        git_branch: eff_git_branch,
        append_msgs: &item.messages,
        append_evs: &item.events,
    });
    let Some(base_preview) = verify_stored_blobs_healthy(
        state,
        tx,
        tenant_id,
        project_id,
        &item.session_id,
        dek,
        &existing_hdr,
        recompute,
    )
    .await
    .map_err(TxErr::Api)?
    else {
        return Ok(ItemOutcome::NeedsResync);
    };
    let actual_uncompressed = exact_merged_json_bytes(
        base_preview.actual_uncompressed_bytes,
        item.delta.base_message_count,
        item.delta.base_event_count,
        item.msgs_json.as_deref(),
        item.evs_json.as_deref(),
    );
    if actual_uncompressed > MAX_DECOMPRESSED_BLOB_BYTES as usize {
        return Ok(ItemOutcome::RejectedOversize);
    }

    if let Some(msgs_json) = &item.msgs_json {
        let seq = match i32::try_from(next_msg_chunks) {
            Ok(v) => v,
            Err(_) => return Ok(ItemOutcome::RejectedOversize),
        };
        let enc_chunk = encrypt_blob(
            dek,
            &session_chunk_aad(tenant_id, project_id, &item.session_id, "messages", seq),
            msgs_json,
        )
        .map_err(|err| TxErr::Api(map_encrypt_err(err)))?;
        tx.execute(
            "INSERT INTO session_blob_chunks (project_id, session_id, kind, chunk_seq, encrypted_payload)
             VALUES ($1, $2, 'messages', $3, $4)",
            &[&project_id, &item.session_id, &seq, &enc_chunk],
        )
        .await?;
    }
    if let Some(evs_json) = &item.evs_json {
        let seq = match i32::try_from(next_ev_chunks) {
            Ok(v) => v,
            Err(_) => return Ok(ItemOutcome::RejectedOversize),
        };
        let enc_chunk = encrypt_blob(
            dek,
            &session_chunk_aad(tenant_id, project_id, &item.session_id, "events", seq),
            evs_json,
        )
        .map_err(|err| TxErr::Api(map_encrypt_err(err)))?;
        tx.execute(
            "INSERT INTO session_blob_chunks (project_id, session_id, kind, chunk_seq, encrypted_payload)
             VALUES ($1, $2, 'events', $3, $4)",
            &[&project_id, &item.session_id, &seq, &enc_chunk],
        )
        .await?;
    }

    let next_excerpt = if preserve_meta {
        existing_hdr
            .excerpt
            .clone()
            .or_else(|| eff_summary.and_then(|s| clean_preview_text(s, 240)))
    } else {
        eff_summary.and_then(|s| clean_preview_text(s, 240))
    }
    .or(base_preview.user_excerpt)
    .or_else(|| item.delta_user_excerpt.clone())
    .or(base_preview.any_excerpt)
    .or_else(|| item.delta_any_excerpt.clone());
    let next_last_reply = item
        .delta_last_reply
        .clone()
        .or(base_preview.last_reply_excerpt);
    let next_header = EncryptedHeader {
        title: eff_title.to_string(),
        excerpt: next_excerpt,
        summary: eff_summary.map(str::to_string),
        last_reply_excerpt: next_last_reply,
        message_count: Some(total_msgs),
        event_count: Some(total_evs),
        msg_chain: Some(item.delta.expected_msg_chain.clone()),
        ev_chain: Some(item.delta.expected_ev_chain.clone()),
        msg_chunk_count: next_msg_chunks,
        ev_chunk_count: next_ev_chunks,
        uncompressed_bytes: Some(actual_uncompressed),
        revision: next_revision,
        rewind_floor_ts_ms: existing_hdr.rewind_floor_ts_ms,
        abandoned_msg_prefixes: existing_hdr.abandoned_msg_prefixes.clone(),
        abandoned_ev_prefixes: existing_hdr.abandoned_ev_prefixes.clone(),
    };
    let header_json =
        serde_json::to_vec(&next_header).map_err(|e| TxErr::Api(ApiError::internal(e)))?;
    let enc_header = encrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, &item.session_id, "header"),
        &header_json,
    )
    .map_err(|err| TxErr::Api(map_encrypt_err(err)))?;

    let persisted = tx
        .query_opt(
            "UPDATE sessions
             SET updated_at = $3,
                 git_branch = $4,
                 head_commit = $5,
                 web_url = $6,
                 encrypted_header = $7
             WHERE project_id = $1 AND session_id = $2 AND retract_state = 'active'
             RETURNING started_at, updated_at, source",
            &[
                &project_id,
                &item.session_id,
                &next_updated,
                &eff_git_branch,
                &eff_head_commit,
                &Some(item.web_url.as_str()),
                &enc_header,
            ],
        )
        .await?;
    let Some(persisted) = persisted else {
        return Ok(ItemOutcome::SkippedRetracted);
    };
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

    if let Some((blind_hashes, file_hashes, tokens_digest)) = base_preview.recomputed_index {
        upsert_search_index(
            tx,
            project_id,
            &item.session_id,
            &tokens_digest,
            &blind_hashes,
            &file_hashes,
        )
        .await?;
    } else {
        let delta_blind = if preserve_meta {
            &item.content_blind_hashes
        } else {
            &item.blind_hashes
        };
        merge_search_index_union(
            tx,
            project_id,
            &item.session_id,
            delta_blind,
            &item.file_hashes,
        )
        .await?;
    }
    Ok(ItemOutcome::Accepted(next_revision))
}
