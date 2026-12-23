use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::Result;
use team_proto::api::{
    IngestBatchRequest, IngestBatchResponse, IngestSessionPayload, IngestV2SessionEntry,
};

use crate::config::TeamClientConfig;
use crate::http::{UploadAuthorization, ingest_batch};
use crate::sync_checkpoint::{
    BatchAccum, BuiltV2Batch, build_v2_entries, checkpoint_is_prefix_of, coalesce_batch,
    exceeds_session_blob_limit, post_v2_group_isolating_413, split_entries_by_wire_budget,
};
pub use crate::sync_checkpoint::{
    IncrementalExportRun, SessionCheckpoint, SyncCheckpointStore, ensure_all_sessions_persisted,
    load_sync_checkpoints,
};

const MAX_SESSION_UNCOMPRESSED_BYTES: usize = 128 * 1024 * 1024;
const EXACT_SIZE_CHECK_ESTIMATE_BYTES: usize = 16 * 1024 * 1024;
const MAX_DEFERRED_EST_BYTES: usize = 32 * 1024 * 1024;

#[allow(clippy::too_many_arguments)]
fn send_primary_v2_sessions(
    cfg: &mut TeamClientConfig,
    token: &(impl UploadAuthorization + ?Sized),
    repo_remote: &str,
    primary_sessions: Vec<IngestSessionPayload>,
    store: &mut SyncCheckpointStore,
    v2_supported: &mut bool,
    allow_cas: bool,
    unpersisted_413_ids: &mut Vec<String>,
    unpersisted_oversize_ids: &mut Vec<String>,
) -> Result<(usize, usize)> {
    if primary_sessions.is_empty() {
        return Ok((0, 0));
    }
    if !*v2_supported {
        let v1_resp = ingest_batch(
            cfg,
            token,
            &IngestBatchRequest {
                repo_remote: repo_remote.to_string(),
                sessions: primary_sessions,
            },
        )?;
        return Ok((v1_resp.accepted, v1_resp.skipped_retracted));
    }
    let BuiltV2Batch {
        entries,
        next_checkpoints,
        wire_to_local,
    } = build_v2_entries(&primary_sessions, store, allow_cas);
    let delta_wire_ids: HashSet<String> = entries
        .iter()
        .filter(|e| e.delta.is_some())
        .map(|e| e.session.session_id.clone())
        .collect();
    let local_to_wire: HashMap<String, String> = wire_to_local
        .iter()
        .map(|(w, l)| (l.clone(), w.clone()))
        .collect();
    let cp_map: HashMap<String, SessionCheckpoint> = next_checkpoints.into_iter().collect();
    let entry_groups = split_entries_by_wire_budget(entries);
    let mut accum = BatchAccum::default();

    for (idx, group) in entry_groups.iter().enumerate() {
        if !post_v2_group_isolating_413(cfg, token, repo_remote, group, &mut accum, false)? {
            anyhow::ensure!(
                idx == 0
                    && accum.accepted == 0
                    && store.sessions.values().all(|cp| {
                        cp.revision.is_none() && cp.target_session_id.is_none() && !cp.multi_branch
                    }),
                "Team requires ingest-v2 to preserve confirmed sessions and conflict copies."
            );
            *v2_supported = false;
            let response = ingest_batch(
                cfg,
                token,
                &IngestBatchRequest {
                    repo_remote: repo_remote.to_string(),
                    sessions: primary_sessions,
                },
            )?;
            if response.accepted == cp_map.len() && response.skipped_retracted == 0 {
                store.sessions.extend(cp_map);
            } else {
                store.sessions.clear();
            }
            return Ok((response.accepted, response.skipped_retracted));
        }
    }

    let mut kept_oversize = Vec::new();
    for wire_sid in accum.rejected_oversize_ids.drain(..) {
        let local_sid = wire_to_local
            .get(&wire_sid)
            .map_or(wire_sid.as_str(), String::as_str);
        let can_heal_full = delta_wire_ids.contains(&wire_sid)
            && primary_sessions
                .iter()
                .find(|s| s.session_id == local_sid)
                .is_some_and(|s| {
                    !exceeds_session_blob_limit(
                        s,
                        MAX_SESSION_UNCOMPRESSED_BYTES,
                        EXACT_SIZE_CHECK_ESTIMATE_BYTES,
                    )
                });
        if can_heal_full {
            accum.evict_ids.remove(&wire_sid);
            accum.skipped = accum.skipped.saturating_sub(1);
            accum.resync_ids.push(wire_sid);
        } else {
            kept_oversize.push(wire_sid);
        }
    }
    accum.rejected_oversize_ids = kept_oversize;

    if !accum.resync_ids.is_empty() {
        let resync_local_set: HashSet<String> = accum
            .resync_ids
            .drain(..)
            .map(|w| wire_to_local.get(&w).cloned().unwrap_or(w))
            .collect();
        let retry_entries: Vec<IngestV2SessionEntry> = primary_sessions
            .iter()
            .filter(|s| resync_local_set.contains(s.session_id.as_str()))
            .map(|s| {
                let mut sess = s.clone();
                if let Some(w) = local_to_wire.get(&s.session_id) {
                    sess.session_id = w.clone();
                }
                IngestV2SessionEntry {
                    session: sess,
                    delta: None,
                    replace_base: None,
                }
            })
            .collect();
        for group in split_entries_by_wire_budget(retry_entries) {
            anyhow::ensure!(
                post_v2_group_isolating_413(cfg, token, repo_remote, &group, &mut accum, true)?,
                "Team requires ingest-v2 to retry a partial upload."
            );
        }
    }

    for wire_sid in accum.rejected_413_ids {
        let local_sid = wire_to_local.get(&wire_sid).cloned().unwrap_or(wire_sid);
        unpersisted_413_ids.push(local_sid);
    }
    for wire_sid in accum.rejected_oversize_ids {
        let local_sid = wire_to_local.get(&wire_sid).cloned().unwrap_or(wire_sid);
        eprintln!("warning: session {local_sid} exceeds 128 MiB limit and was skipped");
        unpersisted_oversize_ids.push(local_sid);
    }
    for wire_sid in &accum.multi_branch_ids {
        let local_sid = wire_to_local
            .get(wire_sid)
            .map_or(wire_sid.as_str(), String::as_str);
        store.mark_multi_branch(local_sid);
    }
    for wire_sid in &accum.evict_ids {
        let local_sid = wire_to_local
            .get(wire_sid)
            .map_or(wire_sid.as_str(), String::as_str);
        store.sessions.remove(local_sid);
    }
    for wire_sid in accum.accepted_ids {
        let local_sid = wire_to_local
            .get(&wire_sid)
            .cloned()
            .unwrap_or_else(|| wire_sid.clone());
        if let Some(mut cp) = cp_map.get(&local_sid).cloned() {
            if let Some(fork_sid) = accum.conflict_forks.get(&wire_sid) {
                store.mark_multi_branch(&local_sid);
                cp.multi_branch = true;
                cp.target_session_id = Some(fork_sid.clone());
                if let Some(rev) = accum
                    .session_revisions
                    .get(fork_sid)
                    .or_else(|| accum.session_revisions.get(&wire_sid))
                {
                    cp.revision = Some(*rev);
                }
            } else {
                cp.multi_branch = store.is_multi_branch(&local_sid);
                if let Some(rev) = accum.session_revisions.get(&wire_sid) {
                    cp.revision = Some(*rev);
                }
                if wire_sid != local_sid {
                    cp.target_session_id = Some(wire_sid);
                }
            }
            store.sessions.insert(local_sid, cp);
        }
    }
    Ok((accum.accepted, accum.skipped))
}

fn post_extra_divergent_branches(
    cfg: &mut TeamClientConfig,
    token: &(impl UploadAuthorization + ?Sized),
    repo_remote: &str,
    extra: Vec<IngestSessionPayload>,
    v2_supported: &mut bool,
    unpersisted_413_ids: &mut Vec<String>,
    unpersisted_oversize_ids: &mut Vec<String>,
) -> Result<(usize, usize)> {
    if extra.is_empty() {
        return Ok((0, 0));
    }
    if !*v2_supported {
        let resp = ingest_batch(
            cfg,
            token,
            &IngestBatchRequest {
                repo_remote: repo_remote.to_string(),
                sessions: extra,
            },
        )?;
        return Ok((resp.accepted, resp.skipped_retracted));
    }
    let entries: Vec<IngestV2SessionEntry> = extra
        .into_iter()
        .map(|session| IngestV2SessionEntry {
            session,
            delta: None,
            replace_base: None,
        })
        .collect();
    let groups = split_entries_by_wire_budget(entries);
    let mut accum = BatchAccum::default();
    for (idx, group) in groups.iter().enumerate() {
        if !post_v2_group_isolating_413(cfg, token, repo_remote, group, &mut accum, true)? {
            *v2_supported = false;
            let remaining: Vec<IngestSessionPayload> = groups[idx..]
                .iter()
                .flatten()
                .map(|e| e.session.clone())
                .collect();
            let v1 = ingest_batch(
                cfg,
                token,
                &IngestBatchRequest {
                    repo_remote: repo_remote.to_string(),
                    sessions: remaining,
                },
            )?;
            return Ok((
                accum.accepted + v1.accepted,
                accum.skipped + v1.skipped_retracted,
            ));
        }
    }
    unpersisted_413_ids.extend(accum.rejected_413_ids);
    for sid in &accum.rejected_oversize_ids {
        eprintln!("warning: session {sid} exceeds 128 MiB limit and was skipped");
    }
    unpersisted_oversize_ids.extend(accum.rejected_oversize_ids);
    Ok((accum.accepted, accum.skipped))
}

#[cfg(test)]
pub fn ingest_batch_incremental(
    cfg: &mut TeamClientConfig,
    token: &(impl UploadAuthorization + ?Sized),
    repo_remote: &str,
    sessions: Vec<IngestSessionPayload>,
    store: &mut SyncCheckpointStore,
    v2_supported: &mut bool,
) -> Result<IngestBatchResponse> {
    let mut run = IncrementalExportRun::default();
    let first = ingest_batch_incremental_streaming(
        cfg,
        token,
        repo_remote,
        sessions,
        store,
        v2_supported,
        &mut run,
    )?;
    let tail = flush_deferred_export_run(cfg, token, repo_remote, store, v2_supported, &mut run)?;
    Ok(IngestBatchResponse {
        accepted: first.accepted + tail.accepted,
        skipped_retracted: first.skipped_retracted + tail.skipped_retracted,
    })
}

pub fn ingest_batch_incremental_streaming(
    cfg: &mut TeamClientConfig,
    token: &(impl UploadAuthorization + ?Sized),
    repo_remote: &str,
    sessions: Vec<IngestSessionPayload>,
    store: &mut SyncCheckpointStore,
    v2_supported: &mut bool,
    run: &mut IncrementalExportRun,
) -> Result<IngestBatchResponse> {
    ingest_batch_incremental_streaming_with_cap(
        cfg,
        token,
        repo_remote,
        sessions,
        store,
        v2_supported,
        run,
        MAX_DEFERRED_EST_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn ingest_batch_incremental_streaming_with_cap(
    cfg: &mut TeamClientConfig,
    token: &(impl UploadAuthorization + ?Sized),
    repo_remote: &str,
    sessions: Vec<IngestSessionPayload>,
    store: &mut SyncCheckpointStore,
    v2_supported: &mut bool,
    run: &mut IncrementalExportRun,
    max_deferred_bytes: usize,
) -> Result<IngestBatchResponse> {
    let raw_coalesced = coalesce_batch(sessions);
    let mut coalesced = Vec::with_capacity(raw_coalesced.len());
    let mut pre_skipped_oversize = 0usize;
    for s in raw_coalesced {
        if exceeds_session_blob_limit(
            &s,
            MAX_SESSION_UNCOMPRESSED_BYTES,
            EXACT_SIZE_CHECK_ESTIMATE_BYTES,
        ) {
            eprintln!(
                "warning: session {} exceeds 128 MiB limit and was skipped",
                s.session_id
            );
            run.unpersisted_oversize_ids.push(s.session_id.clone());
            store.sessions.remove(&s.session_id);
            pre_skipped_oversize += 1;
            continue;
        }
        coalesced.push(s);
    }
    if coalesced.is_empty() {
        return Ok(IngestBatchResponse {
            accepted: 0,
            skipped_retracted: pre_skipped_oversize,
        });
    }
    if !*v2_supported {
        let v1_resp = ingest_batch(
            cfg,
            token,
            &IngestBatchRequest {
                repo_remote: repo_remote.to_string(),
                sessions: coalesced,
            },
        )?;
        return Ok(IngestBatchResponse {
            accepted: v1_resp.accepted,
            skipped_retracted: v1_resp.skipped_retracted + pre_skipped_oversize,
        });
    }

    let mut id_counts: HashMap<String, usize> = HashMap::with_capacity(coalesced.len());
    for s in &coalesced {
        *id_counts.entry(s.session_id.clone()).or_insert(0) += 1;
    }
    let mut immediate_primaries = Vec::with_capacity(coalesced.len());
    let mut immediate_extra_divergent = Vec::new();
    for s in coalesced {
        let is_multi = id_counts.get(&s.session_id).copied().unwrap_or(0) > 1;
        let diverges_from_cp = store
            .sessions
            .get(&s.session_id)
            .is_some_and(|prev| !checkpoint_is_prefix_of(prev, &s));
        if run.sent_primary_ids.contains(&s.session_id) && diverges_from_cp {
            store.mark_multi_branch(&s.session_id);
        }
        if store.is_multi_branch(&s.session_id)
            && !is_multi
            && !run.deferred_ids.contains(&s.session_id)
        {
            if diverges_from_cp {
                immediate_extra_divergent.push(s);
            } else {
                run.sent_primary_ids.insert(s.session_id.clone());
                immediate_primaries.push(s);
            }
            continue;
        }
        if run.deferred_ids.contains(&s.session_id) || is_multi || diverges_from_cp {
            run.deferred_ids.insert(s.session_id.clone());
            run.deferred_est_bytes = run
                .deferred_est_bytes
                .saturating_add(s.estimated_json_bytes());
            run.deferred_sessions.push(s);
        } else {
            run.sent_primary_ids.insert(s.session_id.clone());
            immediate_primaries.push(s);
        }
    }

    let (mut acc, mut skip) = send_primary_v2_sessions(
        cfg,
        token,
        repo_remote,
        immediate_primaries,
        store,
        v2_supported,
        false,
        &mut run.unpersisted_413_ids,
        &mut run.unpersisted_oversize_ids,
    )?;
    let (ea, es) = post_extra_divergent_branches(
        cfg,
        token,
        repo_remote,
        immediate_extra_divergent,
        v2_supported,
        &mut run.unpersisted_413_ids,
        &mut run.unpersisted_oversize_ids,
    )?;
    acc += ea;
    skip += es;
    if run.deferred_est_bytes > max_deferred_bytes {
        run.overflow_no_cas_ids
            .extend(run.deferred_ids.iter().cloned());
        let overflow =
            flush_deferred_internal(cfg, token, repo_remote, store, v2_supported, run, false)?;
        acc += overflow.accepted;
        skip += overflow.skipped_retracted;
    }
    Ok(IngestBatchResponse {
        accepted: acc,
        skipped_retracted: skip + pre_skipped_oversize,
    })
}

pub fn flush_deferred_export_run(
    cfg: &mut TeamClientConfig,
    token: &(impl UploadAuthorization + ?Sized),
    repo_remote: &str,
    store: &mut SyncCheckpointStore,
    v2_supported: &mut bool,
    run: &mut IncrementalExportRun,
) -> Result<IngestBatchResponse> {
    flush_deferred_internal(cfg, token, repo_remote, store, v2_supported, run, true)
}

fn flush_deferred_internal(
    cfg: &mut TeamClientConfig,
    token: &(impl UploadAuthorization + ?Sized),
    repo_remote: &str,
    store: &mut SyncCheckpointStore,
    v2_supported: &mut bool,
    run: &mut IncrementalExportRun,
    allow_single_cas: bool,
) -> Result<IngestBatchResponse> {
    if run.deferred_sessions.is_empty() {
        run.deferred_est_bytes = 0;
        run.deferred_ids.clear();
        return Ok(IngestBatchResponse {
            accepted: 0,
            skipped_retracted: 0,
        });
    }
    let coalesced = coalesce_batch(std::mem::take(&mut run.deferred_sessions));
    run.deferred_ids.clear();
    run.deferred_est_bytes = 0;
    let mut grouped: BTreeMap<String, Vec<IngestSessionPayload>> = BTreeMap::new();
    for s in coalesced {
        grouped.entry(s.session_id.clone()).or_default().push(s);
    }

    let mut cas_primaries = Vec::new();
    let mut no_cas_primaries = Vec::new();
    let mut extra_divergent = Vec::new();
    for (sid, mut group) in grouped {
        let already_sent = run.sent_primary_ids.contains(&sid);
        let has_divergent = group.iter().any(|s| {
            store
                .sessions
                .get(&sid)
                .is_some_and(|p| !checkpoint_is_prefix_of(p, s))
        });
        if group.len() > 1 || ((already_sent || !allow_single_cas) && has_divergent) {
            store.mark_multi_branch(&sid);
        }
        let can_cas = allow_single_cas
            && group.len() == 1
            && !already_sent
            && !store.is_multi_branch(&sid)
            && !run.overflow_no_cas_ids.contains(&sid);
        if can_cas {
            run.sent_primary_ids.insert(sid);
            cas_primaries.push(group.remove(0));
            continue;
        }
        let match_pos = if already_sent {
            group.iter().position(|s| {
                store
                    .sessions
                    .get(&sid)
                    .is_some_and(|prev| checkpoint_is_prefix_of(prev, s))
            })
        } else {
            group.iter().position(|s| {
                store
                    .sessions
                    .get(&sid)
                    .is_none_or(|prev| checkpoint_is_prefix_of(prev, s))
            })
        };
        if let Some(pos) = match_pos {
            run.sent_primary_ids.insert(sid);
            no_cas_primaries.push(group.remove(pos));
        }
        extra_divergent.extend(group);
    }

    let (a1, s1) = send_primary_v2_sessions(
        cfg,
        token,
        repo_remote,
        cas_primaries,
        store,
        v2_supported,
        true,
        &mut run.unpersisted_413_ids,
        &mut run.unpersisted_oversize_ids,
    )?;
    let (a2, s2) = send_primary_v2_sessions(
        cfg,
        token,
        repo_remote,
        no_cas_primaries,
        store,
        v2_supported,
        false,
        &mut run.unpersisted_413_ids,
        &mut run.unpersisted_oversize_ids,
    )?;
    let (a3, s3) = post_extra_divergent_branches(
        cfg,
        token,
        repo_remote,
        extra_divergent,
        v2_supported,
        &mut run.unpersisted_413_ids,
        &mut run.unpersisted_oversize_ids,
    )?;
    Ok(IngestBatchResponse {
        accepted: a1 + a2 + a3,
        skipped_retracted: s1 + s2 + s3,
    })
}

#[cfg(test)]
#[path = "sync_delta_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "sync_delta_round9_tests.rs"]
mod round9_tests;
