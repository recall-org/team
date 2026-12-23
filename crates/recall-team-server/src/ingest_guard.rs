use team_proto::api::{
    IngestEventPayload, IngestReplaceBase, advance_event_chain, advance_message_chain, chain_to_hex,
};
use team_proto::federation::TeamMessage;
use tokio_postgres::Transaction;

use crate::crypto::{decrypt_blob, encrypt_blob, generate_random_32, session_aad};
use crate::ingest_compact::chunks_parity_by_kind;
use crate::ingest_conflict::{
    GuardErr, build_stored_prefix_chains, classify_non_cas_divergence, is_v1_content_extension,
};
use crate::ingest_heal::{
    build_healed_header_preserving_meta, fork_for_partial_corruption, has_stored_chunks_by_kind,
    load_stored_blobs_independently, session_has_conflict_forks,
};
use crate::ingest_lock::{EncryptedHeader, PreparedSession, map_encrypt_err};
use crate::lineage_score::to_epoch_ms;
use crate::state::ApiError;

const MAX_ABANDONED_PREFIXES: usize = 64;
const MAX_CAS_STEPS_PER_DIM: usize = 32;

fn push_abandoned(list: &mut Vec<(usize, String)>, entry: (usize, String)) {
    if !list.contains(&entry) {
        list.push(entry);
        if list.len() > MAX_ABANDONED_PREFIXES {
            let excess = list.len() - MAX_ABANDONED_PREFIXES;
            list.drain(..excess);
        }
    }
}

fn prefix_touches_abandoned(item: &PreparedSession, hdr: &EncryptedHeader) -> bool {
    hdr.abandoned_msg_prefixes.iter().any(|(len, hash)| {
        *len <= item.message_count && chain_to_hex(item.msg_prefix_chains[*len]) == *hash
    }) || hdr.abandoned_ev_prefixes.iter().any(|(len, hash)| {
        *len <= item.event_count && chain_to_hex(item.ev_prefix_chains[*len]) == *hash
    })
}

fn is_stale_abandoned_full(
    stored_msg_prefixes: &[[u8; 32]],
    stored_ev_prefixes: &[[u8; 32]],
    item: &PreparedSession,
    hdr: &EncryptedHeader,
) -> bool {
    let msg_old = (item.message_count < stored_msg_prefixes.len()
        && item.msg_prefix_chains[item.message_count] == stored_msg_prefixes[item.message_count])
        || hdr
            .abandoned_msg_prefixes
            .iter()
            .any(|(len, h)| *len == item.message_count && h == &item.msg_chain);
    let ev_old = (item.event_count < stored_ev_prefixes.len()
        && item.ev_prefix_chains[item.event_count] == stored_ev_prefixes[item.event_count])
        || hdr
            .abandoned_ev_prefixes
            .iter()
            .any(|(len, h)| *len == item.event_count && h == &item.ev_chain);
    msg_old && ev_old
}

#[allow(clippy::too_many_arguments)]
fn build_merged_enc_header(
    dek: &[u8; 32],
    tenant_id: &str,
    project_id: &str,
    item: &PreparedSession,
    next_revision: u64,
    floor: Option<i64>,
    ab_msgs: Vec<(usize, String)>,
    ab_evs: Vec<(usize, String)>,
) -> Result<Option<Vec<u8>>, ApiError> {
    if next_revision == 0 && floor.is_none() && ab_msgs.is_empty() && ab_evs.is_empty() {
        return Ok(None);
    }
    let mut merged = item.header.clone();
    merged.revision = next_revision;
    merged.rewind_floor_ts_ms = floor;
    merged.abandoned_msg_prefixes = ab_msgs;
    merged.abandoned_ev_prefixes = ab_evs;
    let json = serde_json::to_vec(&merged).map_err(ApiError::internal)?;
    let enc = encrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, &item.session_id, "header"),
        &json,
    )
    .map_err(map_encrypt_err)?;
    Ok(Some(enc))
}

pub(crate) enum OverwriteDecision {
    Accept {
        effective_updated_at: Option<i64>,
        override_enc_header: Option<Vec<u8>>,
        new_revision: u64,
        preserve_meta: bool,
    },
    AlreadyCurrent {
        update_meta: bool,
        preserve_meta: bool,
        effective_updated_at: Option<i64>,
        override_enc_header: Option<Vec<u8>>,
        new_revision: u64,
    },
    ConflictFork(String),
    SkipStale,
}

fn finalize_abandoned_steps(
    ab: &mut Vec<(usize, String)>,
    step_hashes: Vec<(usize, String)>,
    old_count: usize,
    old_chain: &str,
) {
    if step_hashes.len() <= MAX_CAS_STEPS_PER_DIM {
        for entry in step_hashes {
            push_abandoned(ab, entry);
        }
    } else {
        if let Some(first) = step_hashes.first() {
            push_abandoned(ab, first.clone());
        }
        let tail_start = step_hashes.len().saturating_sub(MAX_CAS_STEPS_PER_DIM - 1);
        for entry in &step_hashes[tail_start..] {
            push_abandoned(ab, entry.clone());
        }
    }
    if old_count > 0 {
        push_abandoned(ab, (old_count, old_chain.to_string()));
    }
}

fn record_abandoned_msg_steps(
    ab_msgs: &mut Vec<(usize, String)>,
    stored_msgs: &[TeamMessage],
    item: &PreparedSession,
    old_msgs: usize,
    old_msg_chain: &str,
) {
    let mut first_k: Option<usize> = None;
    let mut step_hashes: Vec<(usize, String)> = Vec::new();
    let mut cur_m = [0u8; 32];
    for (idx, m) in stored_msgs.iter().enumerate() {
        cur_m = advance_message_chain(cur_m, std::slice::from_ref(m));
        let k = idx + 1;
        if first_k.is_none() && (k > item.message_count || cur_m != item.msg_prefix_chains[k]) {
            first_k = Some(k);
        }
        if first_k.is_some() {
            step_hashes.push((k, chain_to_hex(cur_m)));
        }
    }
    finalize_abandoned_steps(ab_msgs, step_hashes, old_msgs, old_msg_chain);
}

fn record_abandoned_ev_steps(
    ab_evs: &mut Vec<(usize, String)>,
    stored_evs: &[IngestEventPayload],
    item: &PreparedSession,
    old_evs: usize,
    old_ev_chain: &str,
) {
    let mut first_k: Option<usize> = None;
    let mut step_hashes: Vec<(usize, String)> = Vec::new();
    let mut cur_e = [0u8; 32];
    for (idx, e) in stored_evs.iter().enumerate() {
        cur_e = advance_event_chain(cur_e, std::slice::from_ref(e));
        let k = idx + 1;
        if first_k.is_none() && (k > item.event_count || cur_e != item.ev_prefix_chains[k]) {
            first_k = Some(k);
        }
        if first_k.is_some() {
            step_hashes.push((k, chain_to_hex(cur_e)));
        }
    }
    finalize_abandoned_steps(ab_evs, step_hashes, old_evs, old_ev_chain);
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_full_overwrite_guard(
    tx: &Transaction<'_>,
    tenant_id: &str,
    project_id: &str,
    dek: &[u8; 32],
    existing_started_at: i64,
    existing_updated_at: Option<i64>,
    existing_enc_header: &[u8],
    item: &PreparedSession,
    replace_base: Option<&IngestReplaceBase>,
    is_v2: bool,
) -> Result<OverwriteDecision, GuardErr> {
    let existing_ts = to_epoch_ms(existing_updated_at.unwrap_or(existing_started_at));
    let opt_hdr = decrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, &item.session_id, "header"),
        existing_enc_header,
    )
    .ok()
    .and_then(|b| serde_json::from_slice::<EncryptedHeader>(&b).ok());

    let (msg_chunks_ok, ev_chunks_ok) = if let Some(h) = opt_hdr.as_ref() {
        chunks_parity_by_kind(
            tx,
            project_id,
            &item.session_id,
            h.msg_chunk_count,
            h.ev_chunk_count,
        )
        .await?
    } else {
        (false, false)
    };
    let chunks_match_hdr = msg_chunks_ok && ev_chunks_ok;

    let (msg_load, ev_load) =
        load_stored_blobs_independently(tx, tenant_id, project_id, dek, &item.session_id).await?;
    let dec_msgs = msg_load.complete;
    let dec_evs = ev_load.complete;
    let known_msgs = dec_msgs.as_ref().map(Vec::len);
    let known_evs = dec_evs.as_ref().map(Vec::len);
    let known_msg_chain = dec_msgs
        .as_ref()
        .map(|m| chain_to_hex(advance_message_chain([0u8; 32], m)));
    let known_ev_chain = dec_evs
        .as_ref()
        .map(|e| chain_to_hex(advance_event_chain([0u8; 32], e)));
    let header_matches_stored = opt_hdr.as_ref().is_some_and(|h| {
        chunks_match_hdr
            && h.message_count == known_msgs
            && h.event_count == known_evs
            && h.msg_chain.as_deref() == known_msg_chain.as_deref()
            && h.ev_chain.as_deref() == known_ev_chain.as_deref()
    });

    let default_hdr = EncryptedHeader::default();
    let hdr = opt_hdr.as_ref().unwrap_or(&default_hdr);
    let next_rev = if opt_hdr.is_some() {
        hdr.revision.saturating_add(1)
    } else {
        let rnd = generate_random_32();
        let raw = u64::from_le_bytes([
            rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7],
        ]);
        (raw & ((1u64 << 51) - 1)) | (1u64 << 51)
    };
    let preserve_hdr = |rev: u64| {
        build_merged_enc_header(
            dek,
            tenant_id,
            project_id,
            item,
            rev,
            hdr.rewind_floor_ts_ms,
            hdr.abandoned_msg_prefixes.clone(),
            hdr.abandoned_ev_prefixes.clone(),
        )
    };
    let growth_hdr = |pm: bool, rev: u64| {
        if pm {
            build_healed_header_preserving_meta(
                dek,
                tenant_id,
                project_id,
                item,
                opt_hdr.as_ref(),
                true,
                rev,
            )
        } else {
            preserve_hdr(rev)
        }
    };

    let (Some(old_msgs), Some(old_evs), Some(old_msg_chain), Some(old_ev_chain)) = (
        known_msgs,
        known_evs,
        known_msg_chain.as_deref(),
        known_ev_chain.as_deref(),
    ) else {
        let (has_msg_chunks, has_ev_chunks) =
            has_stored_chunks_by_kind(tx, project_id, &item.session_id).await?;
        let unverified_chunks =
            (known_msgs.is_none() && has_msg_chunks) || (known_evs.is_none() && has_ev_chunks);
        let prefix_msgs = dec_msgs.as_deref().or(msg_load.readable_prefix.as_deref());
        let prefix_evs = dec_evs.as_deref().or(ev_load.readable_prefix.as_deref());
        let readable_prefixes_preserved = prefix_msgs.is_none_or(|pm| {
            pm.len() <= item.message_count
                && advance_message_chain([0u8; 32], pm) == item.msg_prefix_chains[pm.len()]
        }) && prefix_evs.is_none_or(|pe| {
            pe.len() <= item.event_count
                && advance_event_chain([0u8; 32], pe) == item.ev_prefix_chains[pe.len()]
        });
        let no_later_chunks =
            !msg_load.has_chunks_after_failure && !ev_load.has_chunks_after_failure;
        if chunks_match_hdr
            && no_later_chunks
            && readable_prefixes_preserved
            && !prefix_touches_abandoned(item, hdr)
            && let Some(h) = opt_hdr.as_ref()
            && let (Some(hm), Some(he), Some(hmc), Some(hec)) = (
                h.message_count,
                h.event_count,
                h.msg_chain.as_deref(),
                h.ev_chain.as_deref(),
            )
        {
            if item.message_count == hm
                && item.event_count == he
                && item.msg_chain == hmc
                && item.ev_chain == hec
            {
                let preserve_meta = item.sort_ts_ms < existing_ts;
                return Ok(OverwriteDecision::AlreadyCurrent {
                    update_meta: true,
                    preserve_meta,
                    effective_updated_at: Some(existing_ts.max(item.sort_ts_ms)),
                    override_enc_header: build_healed_header_preserving_meta(
                        dek,
                        tenant_id,
                        project_id,
                        item,
                        opt_hdr.as_ref(),
                        preserve_meta,
                        next_rev,
                    )
                    .map_err(GuardErr::Api)?,
                    new_revision: next_rev,
                });
            }
            if item.message_count >= hm
                && item.event_count >= he
                && (item.message_count > hm || item.event_count > he)
                && chain_to_hex(item.msg_prefix_chains[hm]) == hmc
                && chain_to_hex(item.ev_prefix_chains[he]) == hec
            {
                let preserve_meta = item.sort_ts_ms < existing_ts;
                return Ok(OverwriteDecision::Accept {
                    effective_updated_at: Some(existing_ts.max(item.sort_ts_ms)),
                    override_enc_header: growth_hdr(preserve_meta, next_rev)
                        .map_err(GuardErr::Api)?,
                    new_revision: next_rev,
                    preserve_meta,
                });
            }
        }
        let can_heal_in_place = !unverified_chunks
            && readable_prefixes_preserved
            && !prefix_touches_abandoned(item, hdr)
            && item.sort_ts_ms > existing_ts;
        if can_heal_in_place {
            return Ok(OverwriteDecision::Accept {
                effective_updated_at: item.updated_at.or(Some(item.sort_ts_ms)),
                override_enc_header: preserve_hdr(next_rev).map_err(GuardErr::Api)?,
                new_revision: next_rev,
                preserve_meta: false,
            });
        }
        return Ok(fork_for_partial_corruption(
            dec_msgs.as_deref(),
            dec_evs.as_deref(),
            has_msg_chunks,
            has_ev_chunks,
            item,
            hdr,
        ));
    };

    let same_counts = item.message_count == old_msgs && item.event_count == old_evs;
    let exact_chain_match = old_msg_chain == item.msg_chain && old_ev_chain == item.ev_chain;
    if same_counts && exact_chain_match {
        let has_chunks = hdr.msg_chunk_count > 0 || hdr.ev_chunk_count > 0;
        let update_meta = !header_matches_stored || has_chunks || item.sort_ts_ms >= existing_ts;
        let rev = if update_meta { next_rev } else { hdr.revision };
        let preserve_meta = update_meta && item.sort_ts_ms < existing_ts;
        let effective = Some(existing_ts.max(item.sort_ts_ms));
        return Ok(OverwriteDecision::AlreadyCurrent {
            update_meta,
            preserve_meta,
            effective_updated_at: effective,
            override_enc_header: if update_meta {
                build_healed_header_preserving_meta(
                    dek,
                    tenant_id,
                    project_id,
                    item,
                    opt_hdr.as_ref(),
                    preserve_meta,
                    rev,
                )
                .map_err(GuardErr::Api)?
            } else {
                None
            },
            new_revision: rev,
        });
    }

    let is_growth = item.message_count >= old_msgs
        && item.event_count >= old_evs
        && (item.message_count > old_msgs || item.event_count > old_evs);
    let strict_prefix_extension = is_growth
        && chain_to_hex(item.msg_prefix_chains[old_msgs]) == old_msg_chain
        && chain_to_hex(item.ev_prefix_chains[old_evs]) == old_ev_chain
        && !prefix_touches_abandoned(item, hdr);
    if strict_prefix_extension {
        let preserve_meta = item.sort_ts_ms < existing_ts;
        return Ok(OverwriteDecision::Accept {
            effective_updated_at: Some(existing_ts.max(item.sort_ts_ms)),
            override_enc_header: growth_hdr(preserve_meta, next_rev).map_err(GuardErr::Api)?,
            new_revision: next_rev,
            preserve_meta,
        });
    }

    let has_conflict_forks = if header_matches_stored && replace_base.is_some() {
        session_has_conflict_forks(tx, project_id, &item.session_id).await?
    } else {
        false
    };
    let cas_matches = header_matches_stored
        && !has_conflict_forks
        && replace_base.is_some_and(|rb| {
            let rev_ok = if hdr.revision == 0 {
                rb.prev_revision.unwrap_or(0) == 0
            } else {
                rb.prev_revision == Some(hdr.revision)
            };
            rev_ok
                && rb.prev_message_count == old_msgs
                && rb.prev_event_count == old_evs
                && rb.prev_msg_chain == old_msg_chain
                && rb.prev_ev_chain == old_ev_chain
        });
    if cas_matches {
        let (Some(stored_msgs), Some(stored_evs)) = (dec_msgs.as_ref(), dec_evs.as_ref()) else {
            let (has_m, has_e) =
                has_stored_chunks_by_kind(tx, project_id, &item.session_id).await?;
            return Ok(fork_for_partial_corruption(
                dec_msgs.as_deref(),
                dec_evs.as_deref(),
                has_m,
                has_e,
                item,
                hdr,
            ));
        };
        let mut ab_msgs = hdr.abandoned_msg_prefixes.clone();
        let msgs_abandoned = item.message_count < old_msgs
            || chain_to_hex(item.msg_prefix_chains[old_msgs]) != old_msg_chain;
        if msgs_abandoned {
            record_abandoned_msg_steps(&mut ab_msgs, stored_msgs, item, old_msgs, old_msg_chain);
        }
        ab_msgs.retain(|(len, h)| {
            *len > item.message_count || chain_to_hex(item.msg_prefix_chains[*len]) != *h
        });

        let mut ab_evs = hdr.abandoned_ev_prefixes.clone();
        let evs_abandoned = item.event_count < old_evs
            || chain_to_hex(item.ev_prefix_chains[old_evs]) != old_ev_chain;
        if evs_abandoned {
            record_abandoned_ev_steps(&mut ab_evs, stored_evs, item, old_evs, old_ev_chain);
        }
        ab_evs.retain(|(len, h)| {
            *len > item.event_count || chain_to_hex(item.ev_prefix_chains[*len]) != *h
        });

        let effective_ts = existing_ts.saturating_add(1).max(item.sort_ts_ms);
        let floor = Some(
            hdr.rewind_floor_ts_ms
                .map_or(effective_ts, |f| f.max(effective_ts)),
        );
        return Ok(OverwriteDecision::Accept {
            effective_updated_at: Some(effective_ts),
            override_enc_header: build_merged_enc_header(
                dek, tenant_id, project_id, item, next_rev, floor, ab_msgs, ab_evs,
            )
            .map_err(GuardErr::Api)?,
            new_revision: next_rev,
            preserve_meta: false,
        });
    }

    let (Some(stored_msgs), Some(stored_evs)) = (dec_msgs.as_ref(), dec_evs.as_ref()) else {
        let (has_m, has_e) = has_stored_chunks_by_kind(tx, project_id, &item.session_id).await?;
        return Ok(fork_for_partial_corruption(
            dec_msgs.as_deref(),
            dec_evs.as_deref(),
            has_m,
            has_e,
            item,
            hdr,
        ));
    };
    let (stored_msg_prefixes, stored_ev_prefixes) =
        build_stored_prefix_chains(stored_msgs, stored_evs);

    if is_stale_abandoned_full(&stored_msg_prefixes, &stored_ev_prefixes, item, hdr) {
        return Ok(OverwriteDecision::SkipStale);
    }

    if !is_v2
        && !prefix_touches_abandoned(item, hdr)
        && hdr.rewind_floor_ts_ms.is_none_or(|f| item.sort_ts_ms > f)
        && item.sort_ts_ms > existing_ts
    {
        let in_msgs: Option<Vec<TeamMessage>> = decrypt_blob(
            dek,
            &session_aad(tenant_id, project_id, &item.session_id, "messages"),
            &item.enc_messages,
        )
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
        let in_evs: Option<Vec<IngestEventPayload>> = decrypt_blob(
            dek,
            &session_aad(tenant_id, project_id, &item.session_id, "events"),
            &item.enc_events,
        )
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
        if let (Some(im), Some(ie)) = (in_msgs, in_evs)
            && is_v1_content_extension(stored_msgs, stored_evs, &im, &ie)
        {
            return Ok(OverwriteDecision::Accept {
                effective_updated_at: item.updated_at.or(Some(item.sort_ts_ms)),
                override_enc_header: preserve_hdr(next_rev).map_err(GuardErr::Api)?,
                new_revision: next_rev,
                preserve_meta: false,
            });
        }
    }

    if let Some(fork_sid) =
        classify_non_cas_divergence(&stored_msg_prefixes, &stored_ev_prefixes, item)
    {
        return Ok(OverwriteDecision::ConflictFork(fork_sid));
    }

    Ok(OverwriteDecision::SkipStale)
}
