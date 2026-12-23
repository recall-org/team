use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use team_proto::api::{IngestBatchResponse, IngestSessionPayload, Role, coalesce_session_group};
use team_proto::remote::normalize_remote;

use crate::crypto::now_ms;
use crate::ingest_compact::read_authenticated_ingest_body;
use crate::ingest_conflict::{
    GuardErr, PendingConflictFork, base_session_id, has_retracted_tombstone,
    persist_conflict_forks, unverified_fork_id, verify_base_session_access,
};
use crate::ingest_guard::{OverwriteDecision, evaluate_full_overwrite_guard};
use crate::ingest_heal::persist_full_session_row;
pub use crate::ingest_lock::{EncryptedHeader, collect_event_paths};
use crate::ingest_lock::{
    MAX_INGEST_DECOMPRESSED_BYTES, PreparedSession, decode_ingest_payload_with_permit,
    is_retryable_tx_error, lock_project_shards_in_order, prepare_session,
};
use crate::ingest_v2_tx::{ItemOutcome, TxErr};
use crate::lineage::correlate_sessions_lineage;
use crate::merged_guard::{MergedGuardVerdict, evaluate_merged_guard_in_tx};
use crate::router::MAX_INGEST_BODY_BYTES;
use crate::session_chunks::normalize_ingest_timestamps;
use crate::state::{ApiError, AppState, authenticate, list_accessible_projects, matches_remote};

pub async fn ingest_batch(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<IngestBatchResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let (body, body_permit) =
        read_authenticated_ingest_body(&state, body, MAX_INGEST_BODY_BYTES).await?;
    let (req, large_permit) =
        decode_ingest_payload_with_permit::<team_proto::api::IngestBatchRequest>(
            &state,
            &headers,
            body,
            body_permit,
            MAX_INGEST_DECOMPRESSED_BYTES,
        )
        .await?;
    let norm_remote = normalize_remote(&req.repo_remote);
    let accessible = list_accessible_projects(&state, &user).await?;
    let Some(project) = accessible.iter().find(|p| matches_remote(p, &norm_remote)) else {
        return Err(ApiError::project_revoked(norm_remote));
    };
    check_upload_destination(&headers, &user.user_id, &project.project_id)?;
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

    let (prepared, skipped_local_only) = {
        let state_bg = Arc::clone(&state);
        let tenant_id = user.tenant_id.clone();
        let project_id = project.project_id.clone();
        let dek_bg = zeroize::Zeroizing::new(*dek);
        let sessions = req.sessions;
        let server_now = now_ms();
        tokio::task::spawn_blocking(move || -> Result<(Vec<PreparedSession>, usize), ApiError> {
            let mut skipped_local_only = 0usize;
            let mut groups: HashMap<String, Vec<IngestSessionPayload>> =
                HashMap::with_capacity(sessions.len());
            for session in sessions {
                if session.local_only {
                    skipped_local_only += 1;
                    continue;
                }
                groups
                    .entry(session.session_id.clone())
                    .or_default()
                    .push(session);
            }
            let mut deduped: Vec<IngestSessionPayload> = groups
                .into_values()
                .flat_map(|group| {
                    coalesce_session_group(group, |s| {
                        normalize_ingest_timestamps(s.started_at, s.updated_at, server_now).2
                    })
                })
                .collect();
            deduped.sort_by(|a, b| a.session_id.cmp(&b.session_id));

            let mut prepared = Vec::with_capacity(deduped.len());
            for session in deduped {
                prepared.push(prepare_session(
                    &state_bg,
                    &tenant_id,
                    &project_id,
                    &dek_bg,
                    &session,
                    server_now,
                )?);
            }
            Ok((prepared, skipped_local_only))
        })
        .await
        .map_err(ApiError::internal)??
    };
    drop(large_permit);

    if prepared.is_empty() {
        return Ok(Json(IngestBatchResponse {
            accepted: 0,
            skipped_retracted: skipped_local_only,
        }));
    }

    let is_owner_or_maintainer = matches!(project.effective_role, Role::Maintainer | Role::Owner);
    let mut batch_session_ids: Vec<&str> = Vec::with_capacity(prepared.len() * 2);
    for item in &prepared {
        let base = base_session_id(&item.session_id);
        if base != item.session_id {
            batch_session_ids.push(base);
        }
        batch_session_ids.push(item.session_id.as_str());
    }

    enum IngestTxError {
        Forbidden,
        Api(ApiError),
        Db(tokio_postgres::Error),
    }
    impl From<tokio_postgres::Error> for IngestTxError {
        fn from(err: tokio_postgres::Error) -> Self {
            Self::Db(err)
        }
    }
    impl From<GuardErr> for IngestTxError {
        fn from(err: GuardErr) -> Self {
            match err {
                GuardErr::Db(e) => Self::Db(e),
                GuardErr::Api(e) => Self::Api(e),
            }
        }
    }
    impl From<TxErr> for IngestTxError {
        fn from(err: TxErr) -> Self {
            match err {
                TxErr::Forbidden => Self::Forbidden,
                TxErr::Api(e) => Self::Api(e),
                TxErr::Db(e) => Self::Db(e),
            }
        }
    }

    struct V1TxResult {
        accepted: usize,
        skipped: usize,
        ids: Vec<String>,
        forks: Vec<(usize, String)>,
    }

    let mut accepted = 0usize;
    let mut skipped_retracted = skipped_local_only;
    let mut accepted_session_ids: Vec<String> = Vec::new();
    let mut pending_fork_indices: Vec<(usize, String)> = Vec::new();

    for attempt in 0..3u8 {
        let ingested_at = now_ms();
        let mut db = state.db.get().await.map_err(ApiError::internal)?;
        let tx_outcome: Result<V1TxResult, IngestTxError> = async {
            let tx = db.transaction().await?;
            lock_project_shards_in_order(&tx, &project.project_id, &batch_session_ids).await?;

            let mut attempt_accepted = 0usize;
            let mut attempt_skipped = skipped_local_only;
            let mut attempt_ids = Vec::with_capacity(prepared.len());
            let mut attempt_forks = Vec::new();

            for (idx, item) in prepared.iter().enumerate() {
                if has_retracted_tombstone(&tx, &project.project_id, &user.user_id, &item.session_id).await? {
                    attempt_skipped += 1;
                    continue;
                }
                if let Some(early) = verify_base_session_access(
                    &tx,
                    &user.tenant_id,
                    &project.project_id,
                    &item.session_id,
                    &user.user_id,
                    is_owner_or_maintainer,
                    &dek,
                )
                .await?
                {
                    if matches!(early, ItemOutcome::SkippedRetracted) {
                        attempt_skipped += 1;
                    }
                    continue;
                }
                let existing = tx
                    .query_opt(
                        "SELECT author_user_id, retract_state, is_merged_pr, started_at, updated_at, encrypted_header
                         FROM sessions
                         WHERE project_id = $1 AND session_id = $2 FOR UPDATE",
                        &[&project.project_id, &item.session_id],
                    )
                    .await?;
                let mut effective_updated = item.updated_at;
                let mut override_enc_header: Option<Vec<u8>> = None;
                let mut preserve_meta = false;
                if let Some(row) = existing {
                    let author_user_id: Option<String> = row.get(0);
                    let retract_state: String = row.get(1);
                    let existing_is_merged_pr: bool = row.get(2);
                    let existing_started_at: i64 = row.get(3);
                    let existing_updated_at: Option<i64> = row.get(4);
                    let existing_enc_header: Vec<u8> = row.get(5);
                    if retract_state != "active" {
                        attempt_skipped += 1;
                        continue;
                    }
                    if author_user_id.as_deref() != Some(user.user_id.as_str())
                        && !is_owner_or_maintainer
                    {
                        return Err(IngestTxError::Forbidden);
                    }
                    if !is_owner_or_maintainer {
                        match evaluate_merged_guard_in_tx(
                            &tx,
                            &user.tenant_id,
                            &project.project_id,
                            &item.session_id,
                            existing_is_merged_pr,
                            Some(&dek),
                            false,
                        )
                        .await?
                        {
                            MergedGuardVerdict::ConfirmedMerged => {
                                attempt_skipped += 1;
                                continue;
                            }
                            MergedGuardVerdict::Unverified => {
                                attempt_forks.push((idx, unverified_fork_id(item)));
                                continue;
                            }
                            MergedGuardVerdict::NotMerged => {}
                        }
                    }
                    match evaluate_full_overwrite_guard(
                        &tx,
                        &user.tenant_id,
                        &project.project_id,
                        &dek,
                        existing_started_at,
                        existing_updated_at,
                        &existing_enc_header,
                        item,
                        None,
                        false,
                    )
                    .await?
                    {
                        OverwriteDecision::Accept {
                            effective_updated_at,
                            override_enc_header: ov,
                            preserve_meta: pm,
                            ..
                        } => {
                            effective_updated = effective_updated_at;
                            override_enc_header = ov;
                            preserve_meta = pm;
                        }
                        OverwriteDecision::AlreadyCurrent {
                            update_meta: false,
                            ..
                        } => {
                            attempt_accepted += 1;
                            continue;
                        }
                        OverwriteDecision::AlreadyCurrent {
                            update_meta: true,
                            preserve_meta: pm,
                            effective_updated_at,
                            override_enc_header: ov,
                            ..
                        } => {
                            effective_updated = effective_updated_at;
                            override_enc_header = ov;
                            preserve_meta = pm;
                        }
                        OverwriteDecision::ConflictFork(fork_sid) => {
                            attempt_forks.push((idx, fork_sid));
                            continue;
                        }
                        OverwriteDecision::SkipStale => {
                            attempt_skipped += 1;
                            continue;
                        }
                    }
                }

                if !persist_full_session_row(
                    &tx,
                    &user.tenant_id,
                    &project.project_id,
                    &user.user_id,
                    &user.email,
                    ingested_at,
                    item,
                    effective_updated,
                    override_enc_header.as_deref(),
                    preserve_meta,
                )
                .await?
                {
                    attempt_skipped += 1;
                    continue;
                }

                attempt_accepted += 1;
                attempt_ids.push(item.session_id.clone());
            }

            tx.commit().await?;
            Ok(V1TxResult {
                accepted: attempt_accepted,
                skipped: attempt_skipped,
                ids: attempt_ids,
                forks: attempt_forks,
            })
        }
        .await;

        match tx_outcome {
            Ok(res) => {
                accepted = res.accepted;
                skipped_retracted = res.skipped;
                accepted_session_ids = res.ids;
                pending_fork_indices = res.forks;
                break;
            }
            Err(IngestTxError::Forbidden) => {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "cannot overwrite another user's session",
                ));
            }
            Err(IngestTxError::Api(err)) => return Err(err),
            Err(IngestTxError::Db(err)) if is_retryable_tx_error(&err) && attempt < 2 => {
                drop(db);
                tokio::time::sleep(Duration::from_millis(15 * (attempt as u64 + 1))).await;
                continue;
            }
            Err(IngestTxError::Db(err)) => return Err(ApiError::internal(err)),
        }
    }

    if !pending_fork_indices.is_empty() {
        let mut slots: Vec<Option<PreparedSession>> = prepared.into_iter().map(Some).collect();
        let mut fork_inputs = Vec::with_capacity(pending_fork_indices.len());
        for (idx, fork_sid) in pending_fork_indices {
            if let Some(full) = slots[idx].take() {
                let orig_sid = full.session_id.clone();
                fork_inputs.push(PendingConflictFork {
                    orig_request_sid: orig_sid,
                    source_item: full,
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
        for (_, fork_sid, _) in fork_res.accepted_entries {
            accepted += 1;
            accepted_session_ids.push(fork_sid);
        }
        skipped_retracted +=
            fork_res.skipped_retracted_ids.len() + fork_res.skipped_stale_ids.len();
    }

    if !accepted_session_ids.is_empty()
        && let Err(err) = correlate_sessions_lineage(
            &state,
            &user.tenant_id,
            user.tenant_kms_revoked,
            user.tenant_key_epoch,
            &project.project_id,
            &project.wrapped_dek,
            &accepted_session_ids,
        )
        .await
    {
        tracing::warn!(
            project_id = %project.project_id,
            error = %err.message,
            "post-ingest lineage correlation failed"
        );
    }

    Ok(Json(IngestBatchResponse {
        accepted,
        skipped_retracted,
    }))
}

fn strip_tagged_block(input: &str, open_tag: &str, close_tag: &str) -> String {
    let mut current = input.to_string();
    loop {
        let lower = current.to_ascii_lowercase();
        let Some(start) = lower.find(open_tag) else {
            break;
        };
        let end = match lower[start + open_tag.len()..].find(close_tag) {
            Some(rel) => start + open_tag.len() + rel + close_tag.len(),
            None => current.len(),
        };
        current.replace_range(start..end, " ");
    }
    current
}

fn strip_tag_token(input: &str, tag: &str) -> String {
    let mut current = input.to_string();
    loop {
        let lower = current.to_ascii_lowercase();
        let Some(start) = lower.find(tag) else {
            break;
        };
        current.replace_range(start..start + tag.len(), " ");
    }
    current
}

pub fn clean_preview_text(raw: &str, max_chars: usize) -> Option<String> {
    if max_chars == 0 {
        return None;
    }
    let stripped = strip_tagged_block(raw, "<additional_metadata>", "</additional_metadata>");
    let stripped = strip_tag_token(&stripped, "<user_request>");
    let stripped = strip_tag_token(&stripped, "</user_request>");
    let collapsed = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let count = collapsed.chars().count();
    if count <= max_chars {
        Some(collapsed)
    } else {
        let keep = max_chars.saturating_sub(3);
        let prefix: String = collapsed.chars().take(keep).collect();
        Some(format!("{}...", prefix.trim_end()))
    }
}

pub(crate) fn check_upload_destination(
    headers: &HeaderMap,
    user_id: &str,
    project_id: &str,
) -> Result<(), ApiError> {
    match (
        headers.get("x-recall-user-id"),
        headers.get("x-recall-project-id"),
    ) {
        (None, None) => Ok(()),
        (Some(user), Some(project)) if user == user_id && project == project_id => Ok(()),
        _ => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "destination_mismatch",
            "Upload account or project changed.",
        )),
    }
}
