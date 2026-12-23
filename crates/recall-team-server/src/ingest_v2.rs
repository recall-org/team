use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use team_proto::api::{
    IngestReplaceBase, IngestSessionPayload, IngestV2BatchRequest, IngestV2BatchResponse,
    IngestV2SessionEntry, Role, coalesce_session_group,
};
use team_proto::remote::normalize_remote;

use crate::crypto::now_ms;
use crate::ingest_compact::{prepare_delta, read_authenticated_ingest_body};
use crate::ingest_conflict::{
    PendingConflictFork, base_session_id, has_retracted_tombstone, persist_conflict_forks,
};
use crate::ingest_heal::session_has_conflict_forks;
use crate::ingest_lock::{
    MAX_V2_INGEST_DECOMPRESSED_BYTES, PreparedSession, decode_ingest_payload_with_permit,
    is_retryable_tx_error, lock_project_shards_in_order, prepare_session,
};
use crate::ingest_v2_tx::{ItemOutcome, PreparedDelta, TxErr, apply_delta_item, apply_full_item};
use crate::lineage::correlate_sessions_lineage;
use crate::session_chunks::normalize_ingest_timestamps;
use crate::state::{ApiError, AppState, authenticate, list_accessible_projects, matches_remote};

pub const MAX_V2_AUTHENTICATED_WIRE_BYTES: usize = 132 * 1024 * 1024;

enum PreparedV2Item {
    Full(Box<PreparedSession>, Option<IngestReplaceBase>),
    Delta(Box<PreparedDelta>),
}

impl PreparedV2Item {
    fn session_id(&self) -> &str {
        match self {
            Self::Full(p, _) => &p.session_id,
            Self::Delta(d) => &d.session_id,
        }
    }
}

fn prepare_entries_blocking(
    state: &AppState,
    tenant_id: &str,
    project_id: &str,
    dek: &[u8; 32],
    entries: Vec<IngestV2SessionEntry>,
    server_now: i64,
) -> Result<(Vec<PreparedV2Item>, usize, Vec<String>), ApiError> {
    let mut skipped_local_only = 0usize;
    let mut raw_groups: HashMap<String, Vec<IngestSessionPayload>> = HashMap::new();
    let mut cas_state: HashMap<String, Option<Option<IngestReplaceBase>>> = HashMap::new();
    let mut deltas: Vec<IngestV2SessionEntry> = Vec::new();
    for entry in entries {
        if entry.session.local_only {
            skipped_local_only += 1;
            continue;
        }
        if entry.delta.is_some() {
            cas_state.insert(entry.session.session_id.clone(), None);
            deltas.push(entry);
            continue;
        }
        let sid = entry.session.session_id.clone();
        let rb = entry.replace_base;
        match cas_state.entry(sid.clone()) {
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(Some(rb));
            }
            std::collections::hash_map::Entry::Occupied(mut o) => {
                if o.get().as_ref() != Some(&rb) {
                    o.insert(None);
                }
            }
        }
        raw_groups.entry(sid).or_default().push(entry.session);
    }

    let mut ordered_raw: Vec<IngestV2SessionEntry> =
        Vec::with_capacity(raw_groups.len() + deltas.len());
    for (sid, group) in raw_groups {
        let coalesced = coalesce_session_group(group, |s| {
            normalize_ingest_timestamps(s.started_at, s.updated_at, server_now).2
        });
        let uniform_rb = if coalesced.len() == 1 {
            cas_state.remove(&sid).flatten().flatten()
        } else {
            None
        };
        for session in coalesced {
            ordered_raw.push(IngestV2SessionEntry {
                session,
                delta: None,
                replace_base: uniform_rb.clone(),
            });
        }
    }
    ordered_raw.extend(deltas);
    ordered_raw.sort_by(|a, b| {
        a.session
            .session_id
            .cmp(&b.session.session_id)
            .then_with(|| {
                let ak = a
                    .delta
                    .as_ref()
                    .map_or((0, 0, 0), |d| (1, d.base_message_count, d.base_event_count));
                let bk = b
                    .delta
                    .as_ref()
                    .map_or((0, 0, 0), |d| (1, d.base_message_count, d.base_event_count));
                ak.cmp(&bk)
            })
    });

    let mut prepared = Vec::with_capacity(ordered_raw.len());
    let mut rejected_oversize = Vec::new();
    for entry in ordered_raw {
        let sid = entry.session.session_id.clone();
        match entry.delta {
            None => match prepare_session(
                state,
                tenant_id,
                project_id,
                dek,
                &entry.session,
                server_now,
            ) {
                Ok(p) => prepared.push(PreparedV2Item::Full(Box::new(p), entry.replace_base)),
                Err(err) if err.status == StatusCode::PAYLOAD_TOO_LARGE => {
                    rejected_oversize.push(sid);
                }
                Err(err) => return Err(err),
            },
            Some(delta) => prepared.push(PreparedV2Item::Delta(Box::new(prepare_delta(
                state,
                project_id,
                dek,
                entry.session,
                delta,
                server_now,
            )?))),
        }
    }
    Ok((prepared, skipped_local_only, rejected_oversize))
}

struct V2TxBatchResult {
    accepted: usize,
    skipped: usize,
    accepted_ids: Vec<String>,
    revisions: BTreeMap<String, u64>,
    retracted_ids: Vec<String>,
    stale_ids: Vec<String>,
    oversize_ids: Vec<String>,
    resync_ids: Vec<String>,
    multi_branch_ids: Vec<String>,
    fork_indices: Vec<(usize, String)>,
}

pub async fn ingest_v2_batch(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<IngestV2BatchResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let (body, body_permit) =
        read_authenticated_ingest_body(&state, body, MAX_V2_AUTHENTICATED_WIRE_BYTES).await?;
    let (req, large_permit): (IngestV2BatchRequest, _) = decode_ingest_payload_with_permit(
        &state,
        &headers,
        body,
        body_permit,
        MAX_V2_INGEST_DECOMPRESSED_BYTES,
    )
    .await?;
    let norm_remote = normalize_remote(&req.repo_remote);
    let accessible = list_accessible_projects(&state, &user).await?;
    let Some(project) = accessible.iter().find(|p| matches_remote(p, &norm_remote)) else {
        return Err(ApiError::project_revoked(norm_remote));
    };
    crate::ingest::check_upload_destination(&headers, &user.user_id, &project.project_id)?;
    if !project.effective_role.can_ingest() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "guest role cannot ingest sessions",
        ));
    }
    let dek = state
        .unwrap_project_dek_epoch(
            &user.tenant_id,
            user.tenant_kms_revoked,
            user.tenant_key_epoch,
            &project.project_id,
            &project.wrapped_dek,
        )
        .map_err(|err| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "kms_unavailable",
                err.to_string(),
            )
        })?;

    let (prepared, skipped_local_only, pre_rejected_oversize) = {
        let state_bg = Arc::clone(&state);
        let tenant_id = user.tenant_id.clone();
        let project_id = project.project_id.clone();
        let dek_bg = zeroize::Zeroizing::new(*dek);
        let entries = req.entries;
        let server_now = now_ms();
        tokio::task::spawn_blocking(move || {
            prepare_entries_blocking(
                &state_bg,
                &tenant_id,
                &project_id,
                &dek_bg,
                entries,
                server_now,
            )
        })
        .await
        .map_err(ApiError::internal)??
    };
    drop(large_permit);

    if prepared.is_empty() {
        return Ok(Json(IngestV2BatchResponse {
            accepted: 0,
            skipped_retracted: skipped_local_only,
            needs_full_resync: Vec::new(),
            accepted_ids: Vec::new(),
            skipped_retracted_ids: Vec::new(),
            skipped_stale_ids: Vec::new(),
            rejected_oversize_ids: pre_rejected_oversize,
            conflict_forks: BTreeMap::new(),
            conflict_fork_ids: Vec::new(),
            multi_branch_ids: Vec::new(),
            session_revisions: BTreeMap::new(),
        }));
    }

    let is_owner_or_maintainer = matches!(project.effective_role, Role::Maintainer | Role::Owner);
    let mut batch_session_ids: Vec<&str> = Vec::with_capacity(prepared.len() * 2);
    for item in &prepared {
        let sid = item.session_id();
        let base = base_session_id(sid);
        if base != sid {
            batch_session_ids.push(base);
        }
        batch_session_ids.push(sid);
    }
    let mut accepted = 0usize;
    let mut skipped_retracted = skipped_local_only;
    let mut accepted_ids: Vec<String> = Vec::new();
    let mut session_revisions: BTreeMap<String, u64> = BTreeMap::new();
    let mut skipped_retracted_ids: Vec<String> = Vec::new();
    let mut skipped_stale_ids: Vec<String> = Vec::new();
    let mut rejected_oversize_ids: Vec<String> = pre_rejected_oversize;
    let mut needs_full_resync: Vec<String> = Vec::new();
    let mut multi_branch_ids: Vec<String> = Vec::new();
    let mut pending_fork_indices: Vec<(usize, String)> = Vec::new();

    for attempt in 0..3u8 {
        let ingested_at = now_ms();
        let mut db = state.db.get().await.map_err(ApiError::internal)?;
        let tx_outcome: Result<V2TxBatchResult, TxErr> = async {
            let tx = db.transaction().await?;
            lock_project_shards_in_order(&tx, &project.project_id, &batch_session_ids).await?;
            let mut att_acc = 0usize;
            let mut att_skip = skipped_local_only;
            let mut att_ids = Vec::new();
            let mut att_revs = BTreeMap::new();
            let mut att_retracted = Vec::new();
            let mut att_stale = Vec::new();
            let mut att_oversize = Vec::new();
            let mut att_resync = Vec::new();
            let mut att_multi = Vec::new();
            let mut att_forks = Vec::new();
            for (idx, item) in prepared.iter().enumerate() {
                let sid = item.session_id();
                if has_retracted_tombstone(&tx, &project.project_id, &user.user_id, sid).await? {
                    att_skip += 1;
                    att_retracted.push(sid.to_string());
                    continue;
                }
                let res = match item {
                    PreparedV2Item::Full(full, replace_base) => {
                        apply_full_item(
                            &tx,
                            &user.tenant_id,
                            &project.project_id,
                            &user.user_id,
                            &user.email,
                            is_owner_or_maintainer,
                            &dek,
                            ingested_at,
                            full,
                            replace_base.as_ref(),
                        )
                        .await?
                    }
                    PreparedV2Item::Delta(delta) => {
                        apply_delta_item(
                            &state,
                            &tx,
                            &user.tenant_id,
                            &project.project_id,
                            &user.user_id,
                            is_owner_or_maintainer,
                            &dek,
                            delta,
                        )
                        .await?
                    }
                };
                match res {
                    ItemOutcome::Accepted(rev) => {
                        att_acc += 1;
                        att_ids.push(sid.to_string());
                        att_revs.insert(sid.to_string(), rev);
                        let base_sid = base_session_id(sid);
                        if session_has_conflict_forks(&tx, &project.project_id, base_sid).await? {
                            att_multi.push(base_sid.to_string());
                        }
                    }
                    ItemOutcome::SkippedRetracted => {
                        att_skip += 1;
                        att_retracted.push(sid.to_string());
                    }
                    ItemOutcome::SkippedStale => {
                        att_skip += 1;
                        att_stale.push(sid.to_string());
                    }
                    ItemOutcome::NeedsResync => att_resync.push(sid.to_string()),
                    ItemOutcome::RejectedOversize => att_oversize.push(sid.to_string()),
                    ItemOutcome::ConflictFork(fork_sid) => att_forks.push((idx, fork_sid)),
                }
            }
            tx.commit().await?;
            Ok(V2TxBatchResult {
                accepted: att_acc,
                skipped: att_skip,
                accepted_ids: att_ids,
                revisions: att_revs,
                retracted_ids: att_retracted,
                stale_ids: att_stale,
                oversize_ids: att_oversize,
                resync_ids: att_resync,
                multi_branch_ids: att_multi,
                fork_indices: att_forks,
            })
        }
        .await;

        match tx_outcome {
            Ok(res) => {
                accepted = res.accepted;
                skipped_retracted = res.skipped;
                accepted_ids = res.accepted_ids;
                session_revisions = res.revisions;
                skipped_retracted_ids = res.retracted_ids;
                skipped_stale_ids = res.stale_ids;
                rejected_oversize_ids.extend(res.oversize_ids);
                needs_full_resync = res.resync_ids;
                multi_branch_ids = res.multi_branch_ids;
                pending_fork_indices = res.fork_indices;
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

    let mut lineage_ids = accepted_ids.clone();
    let mut conflict_forks: BTreeMap<String, String> = BTreeMap::new();
    let mut conflict_fork_ids: Vec<String> = Vec::new();
    if !pending_fork_indices.is_empty() {
        let mut slots: Vec<Option<PreparedV2Item>> = prepared.into_iter().map(Some).collect();
        let mut fork_inputs = Vec::with_capacity(pending_fork_indices.len());
        for (idx, fork_sid) in pending_fork_indices {
            if let Some(PreparedV2Item::Full(full, _)) = slots[idx].take() {
                let orig_sid = full.session_id.clone();
                fork_inputs.push(PendingConflictFork {
                    orig_request_sid: orig_sid,
                    source_item: *full,
                    target_fork_sid: fork_sid,
                });
            }
        }
        let fork_res = persist_conflict_forks(
            &state,
            &user.tenant_id,
            &project.project_id,
            &user.user_id,
            &user.email,
            is_owner_or_maintainer,
            &dek,
            fork_inputs,
        )
        .await?;
        for (orig_sid, fork_sid, rev) in fork_res.accepted_entries {
            accepted += 1;
            accepted_ids.push(orig_sid.clone());
            lineage_ids.push(fork_sid.clone());
            conflict_fork_ids.push(fork_sid.clone());
            multi_branch_ids.push(base_session_id(&orig_sid).to_string());
            session_revisions.insert(fork_sid.clone(), rev);
            session_revisions.entry(orig_sid.clone()).or_insert(rev);
            conflict_forks.entry(orig_sid).or_insert(fork_sid);
        }
        skipped_retracted +=
            fork_res.skipped_retracted_ids.len() + fork_res.skipped_stale_ids.len();
        skipped_retracted_ids.extend(fork_res.skipped_retracted_ids);
        skipped_stale_ids.extend(fork_res.skipped_stale_ids);
        rejected_oversize_ids.extend(fork_res.rejected_oversize_ids);
    }

    needs_full_resync.sort();
    needs_full_resync.dedup();
    accepted_ids.sort();
    accepted_ids.dedup();
    lineage_ids.sort();
    lineage_ids.dedup();
    conflict_fork_ids.sort();
    conflict_fork_ids.dedup();
    multi_branch_ids.sort();
    multi_branch_ids.dedup();
    skipped_retracted_ids.sort();
    skipped_retracted_ids.dedup();
    skipped_stale_ids.sort();
    skipped_stale_ids.dedup();
    rejected_oversize_ids.sort();
    rejected_oversize_ids.dedup();
    if !lineage_ids.is_empty()
        && let Err(err) = correlate_sessions_lineage(
            &state,
            &user.tenant_id,
            user.tenant_kms_revoked,
            user.tenant_key_epoch,
            &project.project_id,
            &project.wrapped_dek,
            &lineage_ids,
        )
        .await
    {
        tracing::warn!(
            project_id = %project.project_id,
            error = %err.message,
            "post-ingest-v2 lineage correlation failed"
        );
    }

    Ok(Json(IngestV2BatchResponse {
        accepted,
        skipped_retracted,
        needs_full_resync,
        accepted_ids,
        skipped_retracted_ids,
        skipped_stale_ids,
        rejected_oversize_ids,
        conflict_forks,
        conflict_fork_ids,
        multi_branch_ids,
        session_revisions,
    }))
}
