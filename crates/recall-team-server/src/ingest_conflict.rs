use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use sha2::{Digest, Sha256};
use team_proto::api::{
    IngestEventPayload, IngestSessionPayload, advance_event_chain, advance_message_chain,
};
use team_proto::federation::TeamMessage;
use tokio_postgres::Transaction;
use zeroize::Zeroizing;

use crate::crypto::{decrypt_blob, now_ms, session_aad};
use crate::ingest_lock::{
    LARGE_INGEST_THRESHOLD_BYTES, PreparedSession, acquire_large_ingest_permit,
    is_retryable_tx_error, lock_project_shards_in_order, prepare_session,
};
use crate::ingest_v2_tx::{ItemOutcome, TxErr, apply_full_item};
use crate::merged_guard::{MergedGuardVerdict, evaluate_merged_guard_in_tx};
use crate::state::{ApiError, AppState};

pub(crate) const CONFLICT_FORK_TITLE_SUFFIX: &str = " (conflict fork)";
const MAX_FORK_HOPS: usize = 4;

pub(crate) enum GuardErr {
    Db(tokio_postgres::Error),
    Api(ApiError),
}

impl From<tokio_postgres::Error> for GuardErr {
    fn from(err: tokio_postgres::Error) -> Self {
        Self::Db(err)
    }
}

pub(crate) fn split_conflict_fork_id(sid: &str) -> (&str, Option<&str>) {
    if let Some((base, suffix)) = sid.rsplit_once("~fork-")
        && !base.is_empty()
        && suffix.len() == 12
        && suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return (base, Some(suffix));
    }
    (sid, None)
}

pub(crate) fn base_session_id(sid: &str) -> &str {
    split_conflict_fork_id(sid).0
}

pub(crate) fn fork_display_title(session_id: &str, raw_title: &str) -> String {
    if split_conflict_fork_id(session_id).1.is_some()
        && !raw_title.ends_with(CONFLICT_FORK_TITLE_SUFFIX)
    {
        format!("{raw_title}{CONFLICT_FORK_TITLE_SUFFIX}")
    } else {
        raw_title.to_string()
    }
}

pub(crate) fn escape_like_pattern(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

pub(crate) async fn has_retracted_tombstone(
    tx: &Transaction<'_>,
    project_id: &str,
    user_id: &str,
    session_id: &str,
) -> Result<bool, tokio_postgres::Error> {
    let base_sid = base_session_id(session_id);
    let row = tx
        .query_opt(
            "SELECT 1 FROM retracted_sessions
             WHERE project_id = $1 AND (session_id = $2 OR session_id = $3)
             UNION ALL
             SELECT 1 FROM retraction_receipts
             WHERE project_id = $1 AND target_key IN ($4, $5)
             LIMIT 1",
            &[
                &project_id,
                &session_id,
                &base_sid,
                &crate::session_retract::target_key(project_id, user_id, session_id),
                &crate::session_retract::target_key(project_id, user_id, base_sid),
            ],
        )
        .await?;
    Ok(row.is_some())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_base_session_access(
    tx: &Transaction<'_>,
    tenant_id: &str,
    project_id: &str,
    session_id: &str,
    user_id: &str,
    is_owner_or_maintainer: bool,
    dek: &[u8; 32],
) -> Result<Option<ItemOutcome>, TxErr> {
    let (base_sid, fork_suffix) = split_conflict_fork_id(session_id);
    if fork_suffix.is_none() {
        return Ok(None);
    }
    let base_row = tx
        .query_opt(
            "SELECT author_user_id, retract_state, is_merged_pr
             FROM sessions
             WHERE project_id = $1 AND session_id = $2",
            &[&project_id, &base_sid],
        )
        .await?;
    if let Some(row) = base_row {
        let base_author: Option<String> = row.get(0);
        let base_state: String = row.get(1);
        let base_merged: bool = row.get(2);
        if base_state != "active" {
            return Ok(Some(ItemOutcome::SkippedRetracted));
        }
        if base_author.as_deref() != Some(user_id) && !is_owner_or_maintainer {
            return Err(TxErr::Forbidden);
        }
        if !is_owner_or_maintainer
            && evaluate_merged_guard_in_tx(
                tx,
                tenant_id,
                project_id,
                base_sid,
                base_merged,
                Some(dek),
                false,
            )
            .await?
                == MergedGuardVerdict::ConfirmedMerged
        {
            return Ok(Some(ItemOutcome::SkippedRetracted));
        }
    }
    Ok(None)
}

pub(crate) fn build_stored_prefix_chains(
    stored_msgs: &[TeamMessage],
    stored_evs: &[IngestEventPayload],
) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let mut mp = Vec::with_capacity(stored_msgs.len().saturating_add(1));
    let mut cur_m = [0u8; 32];
    mp.push(cur_m);
    for msg in stored_msgs {
        cur_m = advance_message_chain(cur_m, std::slice::from_ref(msg));
        mp.push(cur_m);
    }
    let mut ep = Vec::with_capacity(stored_evs.len().saturating_add(1));
    let mut cur_e = [0u8; 32];
    ep.push(cur_e);
    for ev in stored_evs {
        cur_e = advance_event_chain(cur_e, std::slice::from_ref(ev));
        ep.push(cur_e);
    }
    (mp, ep)
}

pub(crate) fn is_v1_content_extension(
    stored_msgs: &[TeamMessage],
    stored_evs: &[IngestEventPayload],
    in_msgs: &[TeamMessage],
    in_evs: &[IngestEventPayload],
) -> bool {
    in_msgs.len() >= stored_msgs.len()
        && in_evs.len() >= stored_evs.len()
        && stored_msgs
            .iter()
            .zip(in_msgs.iter())
            .all(|(a, b)| a.seq == b.seq && a.role == b.role && a.content == b.content)
        && stored_evs.iter().zip(in_evs.iter()).all(|(a, b)| a == b)
}

pub(crate) fn classify_non_cas_divergence(
    stored_msg_prefixes: &[[u8; 32]],
    stored_ev_prefixes: &[[u8; 32]],
    item: &PreparedSession,
) -> Option<String> {
    let stored_m_len = stored_msg_prefixes.len().saturating_sub(1);
    let stored_e_len = stored_ev_prefixes.len().saturating_sub(1);

    if item.message_count <= stored_m_len
        && item.event_count <= stored_e_len
        && item.msg_prefix_chains[item.message_count] == stored_msg_prefixes[item.message_count]
        && item.ev_prefix_chains[item.event_count] == stored_ev_prefixes[item.event_count]
    {
        return None;
    }

    let first_msg_mismatch = (1..=item.message_count.min(stored_m_len))
        .find(|&k| item.msg_prefix_chains[k] != stored_msg_prefixes[k])
        .map(|k| ("msg", k, item.msg_prefix_chains[k]));
    let first_ev_mismatch = (1..=item.event_count.min(stored_e_len))
        .find(|&k| item.ev_prefix_chains[k] != stored_ev_prefixes[k])
        .map(|k| ("ev", k, item.ev_prefix_chains[k]));

    let (tag, k, anchor_chain) = match (first_msg_mismatch, first_ev_mismatch) {
        (Some((mt, km, cm)), Some((et, ke, ce))) => {
            if ke < km {
                (et, ke, ce)
            } else {
                (mt, km, cm)
            }
        }
        (Some(m), None) => m,
        (None, Some(e)) => e,
        (None, None) => {
            if item.message_count > stored_m_len {
                let idx = stored_m_len + 1;
                ("msg", idx, item.msg_prefix_chains[idx])
            } else if item.event_count > stored_e_len {
                let idx = stored_e_len + 1;
                ("ev", idx, item.ev_prefix_chains[idx])
            } else {
                return None;
            }
        }
    };

    let base_sid = base_session_id(&item.session_id);
    let mut hasher = Sha256::new();
    hasher.update(b"recall-conflict-fork/v1");
    hasher.update([0u8]);
    hasher.update(base_sid.as_bytes());
    hasher.update([0u8]);
    hasher.update(tag.as_bytes());
    hasher.update((k as u64).to_le_bytes());
    hasher.update(anchor_chain);
    let digest = hasher.finalize();
    let mut fork_sid = format!("{base_sid}~fork-{}", hex::encode(&digest[..6]));
    if fork_sid == item.session_id {
        let mut h2 = Sha256::new();
        h2.update(b"recall-conflict-fork/v1-hop");
        h2.update([0u8]);
        h2.update(item.session_id.as_bytes());
        h2.update([0u8]);
        h2.update(tag.as_bytes());
        h2.update((k as u64).to_le_bytes());
        h2.update(anchor_chain);
        let d2 = h2.finalize();
        fork_sid = format!("{base_sid}~fork-{}", hex::encode(&d2[..6]));
    }
    Some(fork_sid)
}

pub(crate) fn content_leaf_fork_id(item: &PreparedSession) -> String {
    let base_sid = base_session_id(&item.session_id);
    let mut h = Sha256::new();
    h.update(b"recall-conflict-fork/v1-leaf");
    h.update([0u8]);
    h.update(base_sid.as_bytes());
    h.update([0u8]);
    h.update((item.message_count as u64).to_le_bytes());
    h.update(item.msg_chain.as_bytes());
    h.update((item.event_count as u64).to_le_bytes());
    h.update(item.ev_chain.as_bytes());
    format!("{base_sid}~fork-{}", hex::encode(&h.finalize()[..6]))
}

pub(crate) fn unverified_fork_id(item: &PreparedSession) -> String {
    let leaf = content_leaf_fork_id(item);
    if leaf != item.session_id {
        return leaf;
    }
    let base_sid = base_session_id(&item.session_id);
    let mut h = Sha256::new();
    h.update(b"recall-conflict-fork/v1-unverified-hop");
    h.update([0u8]);
    h.update(item.session_id.as_bytes());
    h.update([0u8]);
    h.update((item.message_count as u64).to_le_bytes());
    h.update(item.msg_chain.as_bytes());
    h.update((item.event_count as u64).to_le_bytes());
    h.update(item.ev_chain.as_bytes());
    format!("{base_sid}~fork-{}", hex::encode(&h.finalize()[..6]))
}

pub(crate) struct PendingConflictFork {
    pub(crate) orig_request_sid: String,
    pub(crate) source_item: PreparedSession,
    pub(crate) target_fork_sid: String,
}

#[derive(Default)]
pub(crate) struct ConflictForkOutcome {
    pub(crate) accepted_entries: Vec<(String, String, u64)>,
    pub(crate) skipped_retracted_ids: Vec<String>,
    pub(crate) skipped_stale_ids: Vec<String>,
    pub(crate) rejected_oversize_ids: Vec<String>,
}

fn prepare_fork_item_blocking(
    state: &AppState,
    tenant_id: &str,
    project_id: &str,
    dek: &[u8; 32],
    pending: &PendingConflictFork,
    server_now: i64,
) -> Result<PreparedSession, ApiError> {
    let src = &pending.source_item;
    let msg_bytes = decrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, &src.session_id, "messages"),
        &src.enc_messages,
    )
    .map_err(ApiError::internal)?;
    let ev_bytes = decrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, &src.session_id, "events"),
        &src.enc_events,
    )
    .map_err(ApiError::internal)?;
    let messages: Vec<TeamMessage> =
        serde_json::from_slice(&msg_bytes).map_err(ApiError::internal)?;
    let events: Vec<IngestEventPayload> =
        serde_json::from_slice(&ev_bytes).map_err(ApiError::internal)?;
    let payload = IngestSessionPayload {
        session_id: pending.target_fork_sid.clone(),
        source: src.source.clone(),
        source_id: src.source_id.clone(),
        title: fork_display_title(&pending.target_fork_sid, &src.header.title),
        summary: src.header.summary.clone(),
        repo_remote: None,
        started_at: src.started_at,
        updated_at: src.updated_at,
        git_branch: src.git_branch.clone(),
        head_commit: src.head_commit.clone(),
        local_only: false,
        is_merged_pr: false,
        outcome_badge: None,
        web_url: None,
        messages,
        events,
    };
    prepare_session(state, tenant_id, project_id, dek, &payload, server_now)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_conflict_forks(
    state: &Arc<AppState>,
    tenant_id: &str,
    project_id: &str,
    user_id: &str,
    user_email: &str,
    is_owner_or_maintainer: bool,
    dek: &[u8; 32],
    initial: Vec<PendingConflictFork>,
) -> Result<ConflictForkOutcome, ApiError> {
    let mut outcome = ConflictForkOutcome::default();
    let mut current = initial;

    for hop in 0..=MAX_FORK_HOPS {
        if current.is_empty() {
            break;
        }
        let needs_large = current.iter().any(|p| {
            p.source_item.header.uncompressed_bytes.unwrap_or(0) > LARGE_INGEST_THRESHOLD_BYTES
        });
        let large_permit = if needs_large {
            Some(acquire_large_ingest_permit(state).await?)
        } else {
            None
        };

        let mut prepared_forks: Vec<(String, PreparedSession)> = {
            let state_bg = Arc::clone(state);
            let tid = tenant_id.to_string();
            let pid = project_id.to_string();
            let dek_bg = Zeroizing::new(*dek);
            let server_now = now_ms();
            let batch = std::mem::take(&mut current);
            tokio::task::spawn_blocking(move || {
                let mut out = Vec::with_capacity(batch.len());
                for item in batch {
                    let prep = prepare_fork_item_blocking(
                        &state_bg, &tid, &pid, &dek_bg, &item, server_now,
                    )?;
                    out.push((item.orig_request_sid, prep));
                }
                Ok::<_, ApiError>(out)
            })
            .await
            .map_err(ApiError::internal)??
        };
        drop(large_permit);

        prepared_forks.sort_by(|a, b| a.1.session_id.cmp(&b.1.session_id));
        let mut lock_ids: Vec<&str> = Vec::with_capacity(prepared_forks.len() * 2);
        for (_, item) in &prepared_forks {
            lock_ids.push(base_session_id(&item.session_id));
            lock_ids.push(&item.session_id);
        }

        struct HopResult {
            accepted: Vec<(String, String, u64)>,
            retracted: Vec<String>,
            stale: Vec<String>,
            oversize: Vec<String>,
            next_hops: Vec<(usize, String)>,
        }

        let mut hop_result: Option<HopResult> = None;
        for attempt in 0..3u8 {
            let ingested_at = now_ms();
            let mut db = state.db.get().await.map_err(ApiError::internal)?;
            let tx_res: Result<HopResult, TxErr> = async {
                let tx = db.transaction().await?;
                lock_project_shards_in_order(&tx, project_id, &lock_ids).await?;
                let mut acc = Vec::new();
                let mut ret = Vec::new();
                let mut stale = Vec::new();
                let mut over = Vec::new();
                let mut next = Vec::new();

                for (idx, (orig_sid, fork_item)) in prepared_forks.iter().enumerate() {
                    if has_retracted_tombstone(&tx, project_id, user_id, &fork_item.session_id)
                        .await?
                    {
                        ret.push(orig_sid.clone());
                        continue;
                    }
                    if let Some(early) = verify_base_session_access(
                        &tx,
                        tenant_id,
                        project_id,
                        &fork_item.session_id,
                        user_id,
                        is_owner_or_maintainer,
                        dek,
                    )
                    .await?
                    {
                        if matches!(early, ItemOutcome::SkippedRetracted) {
                            ret.push(orig_sid.clone());
                        }
                        continue;
                    }
                    match apply_full_item(
                        &tx,
                        tenant_id,
                        project_id,
                        user_id,
                        user_email,
                        is_owner_or_maintainer,
                        dek,
                        ingested_at,
                        fork_item,
                        None,
                    )
                    .await?
                    {
                        ItemOutcome::Accepted(rev) => {
                            acc.push((orig_sid.clone(), fork_item.session_id.clone(), rev));
                        }
                        ItemOutcome::SkippedRetracted => ret.push(orig_sid.clone()),
                        ItemOutcome::SkippedStale | ItemOutcome::NeedsResync => {
                            stale.push(orig_sid.clone());
                        }
                        ItemOutcome::RejectedOversize => over.push(orig_sid.clone()),
                        ItemOutcome::ConflictFork(next_sid) => {
                            if hop + 1 < MAX_FORK_HOPS {
                                next.push((idx, next_sid));
                            } else if hop + 1 == MAX_FORK_HOPS {
                                next.push((idx, content_leaf_fork_id(fork_item)));
                            } else {
                                return Err(TxErr::Api(ApiError::new(
                                    StatusCode::CONFLICT,
                                    "conflict_fork_busy",
                                    "conflict fork hop limit reached; retry sync",
                                )));
                            }
                        }
                    }
                }
                tx.commit().await?;
                Ok(HopResult {
                    accepted: acc,
                    retracted: ret,
                    stale,
                    oversize: over,
                    next_hops: next,
                })
            }
            .await;

            match tx_res {
                Ok(res) => {
                    hop_result = Some(res);
                    break;
                }
                Err(TxErr::Forbidden) => {
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        "forbidden",
                        "cannot overwrite another user's session",
                    ));
                }
                Err(TxErr::Api(err)) => return Err(err),
                Err(TxErr::Db(err)) if is_retryable_tx_error(&err) && attempt < 2 => {
                    drop(db);
                    tokio::time::sleep(Duration::from_millis(15 * (attempt as u64 + 1))).await;
                    continue;
                }
                Err(TxErr::Db(err)) => return Err(ApiError::internal(err)),
            }
        }

        let Some(res) = hop_result else {
            break;
        };
        outcome.accepted_entries.extend(res.accepted);
        outcome.skipped_retracted_ids.extend(res.retracted);
        outcome.skipped_stale_ids.extend(res.stale);
        outcome.rejected_oversize_ids.extend(res.oversize);

        if !res.next_hops.is_empty() {
            let mut slots: Vec<Option<(String, PreparedSession)>> =
                prepared_forks.into_iter().map(Some).collect();
            for (idx, next_sid) in res.next_hops {
                if let Some((orig_sid, src_item)) = slots[idx].take() {
                    current.push(PendingConflictFork {
                        orig_request_sid: orig_sid,
                        source_item: src_item,
                        target_fork_sid: next_sid,
                    });
                }
            }
        }
    }

    Ok(outcome)
}
