use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use axum::http::StatusCode;
use team_proto::api::{RetractOutcome, Role};
use team_proto::retract::{
    DEFAULT_DAILY_CAP, DEFAULT_GRACE_WINDOW_MS, RetractDecision, evaluate_retract,
};

use crate::crypto::now_ms;
use crate::ingest_conflict::{escape_like_pattern, split_conflict_fork_id};
use crate::ingest_lock::lock_project_shards_in_order;
use crate::merged_guard::{MergedGuardVerdict, evaluate_merged_guard_in_tx};
use crate::state::{AccessibleProject, ApiError, AppState, AuthUser};

mod receipt;
pub(crate) use receipt::{retract_upload, target_key};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

fn matches_target_or_fork(target_sid: &str, candidate_sid: &str) -> bool {
    if candidate_sid == target_sid {
        return true;
    }
    if split_conflict_fork_id(target_sid).1.is_some() {
        return false;
    }
    let (base, suffix) = split_conflict_fork_id(candidate_sid);
    suffix.is_some() && base == target_sid
}

fn fork_like_pattern(target_sid: &str) -> Option<String> {
    if split_conflict_fork_id(target_sid).1.is_some() {
        None
    } else {
        Some(format!("{}~fork-%", escape_like_pattern(target_sid)))
    }
}

async fn lock_all_64_project_shards(
    tx: &tokio_postgres::Transaction<'_>,
    project_id: &str,
) -> Result<(), ApiError> {
    tx.execute(
        "INSERT INTO project_session_stats_shards (project_id, shard, active_count, max_sort_ts_ms)
         SELECT $1, g::SMALLINT, 0, NULL::BIGINT
         FROM generate_series(0, 63) AS g
         ON CONFLICT (project_id, shard) DO NOTHING",
        &[&project_id],
    )
    .await
    .map_err(ApiError::internal)?;
    tx.query(
        "SELECT shard
         FROM project_session_stats_shards
         WHERE project_id = $1
         ORDER BY shard ASC
         FOR UPDATE",
        &[&project_id],
    )
    .await
    .map_err(ApiError::internal)?;
    Ok(())
}

pub(crate) async fn retract_session_and_forks(
    state: &Arc<AppState>,
    user: &AuthUser,
    projects: &[AccessibleProject],
    session_id: &str,
    operation_id: Option<&str>,
) -> Result<RetractOutcome, ApiError> {
    if projects.is_empty() {
        return Ok(RetractOutcome::NotFound);
    }
    let project_ids: Vec<&str> = projects.iter().map(|p| p.project_id.as_str()).collect();
    let like_pat = fork_like_pattern(session_id);

    for attempt in 0..3u8 {
        let mut db = state.db.get().await.map_err(ApiError::internal)?;
        let tx = db.transaction().await.map_err(ApiError::internal)?;

        let target_project: Option<String> = if operation_id.is_some() {
            Some(projects[0].project_id.clone())
        } else if let Some(ref pat) = like_pat {
            let rows = tx
                .query(
                    "SELECT project_id, session_id
                     FROM sessions
                     WHERE project_id = ANY($1::TEXT[])
                       AND (session_id = $2 OR session_id LIKE $3 ESCAPE '\\')
                     ORDER BY (session_id = $2) DESC,
                              COALESCE(author_user_id = $4, FALSE) DESC,
                              project_id COLLATE \"C\" ASC,
                              session_id COLLATE \"C\" ASC",
                    &[&project_ids, &session_id, pat, &user.user_id],
                )
                .await
                .map_err(ApiError::internal)?;
            rows.into_iter().find_map(|r| {
                let sid: String = r.get(1);
                matches_target_or_fork(session_id, &sid).then(|| r.get::<_, String>(0))
            })
        } else {
            tx.query_opt(
                "SELECT project_id
                 FROM sessions
                 WHERE project_id = ANY($1::TEXT[]) AND session_id = $2
                 ORDER BY COALESCE(author_user_id = $3, FALSE) DESC,
                          project_id COLLATE \"C\" ASC
                 LIMIT 1",
                &[&project_ids, &session_id, &user.user_id],
            )
            .await
            .map_err(ApiError::internal)?
            .map(|r| r.get(0))
        };

        let Some(target_project_id) = target_project else {
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok(RetractOutcome::NotFound);
        };
        let Some(project) = projects.iter().find(|p| p.project_id == target_project_id) else {
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok(RetractOutcome::NotFound);
        };

        let candidate_rows = if let Some(ref pat) = like_pat {
            tx.query(
                "SELECT session_id FROM sessions
                 WHERE project_id = $1 AND (session_id = $2 OR session_id LIKE $3 ESCAPE '\\')
                 ORDER BY session_id COLLATE \"C\" ASC",
                &[&target_project_id, &session_id, pat],
            )
            .await
            .map_err(ApiError::internal)?
        } else {
            tx.query(
                "SELECT session_id FROM sessions
                 WHERE project_id = $1 AND session_id = $2",
                &[&target_project_id, &session_id],
            )
            .await
            .map_err(ApiError::internal)?
        };
        let mut candidate_sids: Vec<String> = candidate_rows
            .into_iter()
            .map(|r| r.get::<_, String>(0))
            .filter(|sid| matches_target_or_fork(session_id, sid))
            .collect();
        let locked_set: HashSet<String> = candidate_sids.iter().cloned().collect();
        if !locked_set.contains(session_id) {
            candidate_sids.push(session_id.to_string());
        }
        let lock_refs: Vec<&str> = candidate_sids.iter().map(String::as_str).collect();
        if attempt == 2 {
            lock_all_64_project_shards(&tx, &target_project_id).await?;
        } else {
            lock_project_shards_in_order(&tx, &target_project_id, &lock_refs)
                .await
                .map_err(ApiError::internal)?;
        }

        let receipt = operation_id
            .map(|op| receipt::Receipt::new(&target_project_id, &user.user_id, session_id, op));
        if let Some(receipt) = &receipt
            && let Some(prior) = receipt.prior_outcome(&tx, &target_project_id).await?
        {
            receipt.save(&tx, &target_project_id, prior).await?;
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok(prior);
        }
        let locked_rows = tx
            .query(
                "SELECT session_id, author_user_id, is_merged_pr, ingested_at_ms
                 FROM sessions
                 WHERE project_id = $1
                   AND (session_id = $2
                        OR ($3::TEXT IS NOT NULL AND session_id LIKE $3 ESCAPE '\\'))
                 ORDER BY session_id COLLATE \"C\" ASC
                 FOR UPDATE",
                &[&target_project_id, &session_id, &like_pat],
            )
            .await
            .map_err(ApiError::internal)?;

        let matching_rows: Vec<(String, Option<String>, bool, i64)> = locked_rows
            .into_iter()
            .filter_map(|r| {
                let sid: String = r.get(0);
                matches_target_or_fork(session_id, &sid)
                    .then(|| (sid, r.get::<_, Option<String>>(1), r.get(2), r.get(3)))
            })
            .filter(|(_, author, _, _)| {
                receipt.is_none() || author.as_deref() == Some(user.user_id.as_str())
            })
            .collect();
        if matching_rows.is_empty() {
            if let Some(receipt) = &receipt {
                receipt
                    .save(&tx, &target_project_id, RetractOutcome::NotFound)
                    .await?;
            }
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok(RetractOutcome::NotFound);
        }
        let missed_lock = matching_rows
            .iter()
            .any(|(sid, _, _, _)| !locked_set.contains(sid) && sid != session_id);
        if missed_lock && attempt < 2 {
            drop(tx);
            drop(db);
            continue;
        }

        let Some(actor_role) = project.effective_role.to_actor_role() else {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "guest role cannot retract sessions",
            ));
        };
        let is_maintainer = matches!(project.effective_role, Role::Maintainer | Role::Owner);
        let primary_row = matching_rows
            .iter()
            .find(|(sid, _, _, _)| sid == session_id)
            .unwrap_or(&matching_rows[0]);
        if !is_maintainer && primary_row.1.as_deref() != Some(user.user_id.as_str()) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "only the author or a project maintainer can retract this session",
            ));
        }

        let now = now_ms();
        let day_bucket = now / DAY_MS;
        tx.execute(
            "INSERT INTO retract_daily_counts (user_id, day_bucket, count)
             VALUES ($1, $2, 0)
             ON CONFLICT (user_id, day_bucket) DO NOTHING",
            &[&user.user_id, &day_bucket],
        )
        .await
        .map_err(ApiError::internal)?;
        let daily_count: u32 = tx
            .query_one(
                "SELECT count FROM retract_daily_counts
                 WHERE user_id = $1 AND day_bucket = $2 FOR UPDATE",
                &[&user.user_id, &day_bucket],
            )
            .await
            .map_err(ApiError::internal)?
            .get::<_, i32>(0)
            .max(0) as u32;

        let opt_dek = if !is_maintainer && !user.tenant_kms_revoked {
            state
                .unwrap_project_dek_epoch(
                    &user.tenant_id,
                    false,
                    user.tenant_key_epoch,
                    &project.project_id,
                    &project.wrapped_dek,
                )
                .ok()
        } else {
            None
        };

        let mut cur_daily_count = daily_count;
        let mut merged_hard_deleted_count = 0i32;
        let mut outcome = RetractOutcome::Deleted;
        for (row_sid, author_user_id, is_merged_pr, ingested_at_ms) in &matching_rows {
            if !is_maintainer && author_user_id.as_deref() != Some(user.user_id.as_str()) {
                continue;
            }
            let verdict = if is_maintainer {
                if *is_merged_pr {
                    MergedGuardVerdict::ConfirmedMerged
                } else {
                    MergedGuardVerdict::NotMerged
                }
            } else {
                evaluate_merged_guard_in_tx(
                    &tx,
                    &user.tenant_id,
                    &project.project_id,
                    row_sid,
                    *is_merged_pr,
                    opt_dek.as_deref(),
                    true,
                )
                .await
                .map_err(ApiError::internal)?
            };
            let (eff_merged, force_anonymize) = match verdict {
                MergedGuardVerdict::ConfirmedMerged => (true, false),
                MergedGuardVerdict::Unverified => (true, !is_maintainer),
                MergedGuardVerdict::NotMerged => (false, false),
            };
            let decision = if force_anonymize {
                RetractDecision::AnonymizePendingMaintainer
            } else {
                evaluate_retract(
                    actor_role,
                    eff_merged,
                    now.saturating_sub(*ingested_at_ms),
                    DEFAULT_GRACE_WINDOW_MS,
                    cur_daily_count,
                    DEFAULT_DAILY_CAP,
                )
            };
            match decision {
                RetractDecision::ImmediateHardDelete => {
                    tx.execute(
                        "INSERT INTO retracted_sessions (project_id, session_id, retracted_at_ms)
                         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                        &[&project.project_id, row_sid, &now],
                    )
                    .await
                    .map_err(ApiError::internal)?;
                    tx.execute(
                        "DELETE FROM sessions WHERE project_id = $1 AND session_id = $2",
                        &[&project.project_id, row_sid],
                    )
                    .await
                    .map_err(ApiError::internal)?;
                    if eff_merged {
                        cur_daily_count = cur_daily_count.saturating_add(1);
                        merged_hard_deleted_count += 1;
                    }
                }
                RetractDecision::AnonymizePendingMaintainer => {
                    outcome = RetractOutcome::AnonymizedPendingMaintainer;
                    tx.execute(
                        "DELETE FROM session_search_index WHERE project_id = $1 AND session_id = $2",
                        &[&project.project_id, row_sid],
                    )
                    .await
                    .map_err(ApiError::internal)?;
                    tx.execute(
                        "DELETE FROM session_search_meta WHERE project_id = $1 AND session_id = $2",
                        &[&project.project_id, row_sid],
                    )
                    .await
                    .map_err(ApiError::internal)?;
                    tx.execute(
                        "UPDATE sessions
                         SET author_user_id = NULL, author_label = 'anonymous', retract_state = 'pending_maintainer_delete'
                         WHERE project_id = $1 AND session_id = $2",
                        &[&project.project_id, row_sid],
                    )
                    .await
                    .map_err(ApiError::internal)?;
                }
            }
        }
        if let Some(receipt) = &receipt {
            receipt.save(&tx, &target_project_id, outcome).await?;
        }
        if merged_hard_deleted_count > 0 {
            tx.execute(
                "UPDATE retract_daily_counts
                 SET count = count + $3
                 WHERE user_id = $1 AND day_bucket = $2",
                &[&user.user_id, &day_bucket, &merged_hard_deleted_count],
            )
            .await
            .map_err(ApiError::internal)?;
        }
        tx.commit().await.map_err(ApiError::internal)?;
        return Ok(outcome);
    }
    Err(ApiError::internal("could not lock session forks"))
}

pub(crate) async fn admin_delete_retracted_and_forks(
    state: &Arc<AppState>,
    tenant_id: &str,
    session_id: &str,
) -> Result<(), ApiError> {
    let like_pat = fork_like_pattern(session_id);
    for attempt in 0..3u8 {
        let now = now_ms();
        let mut db = state.db.get().await.map_err(ApiError::internal)?;
        let tx = db.transaction().await.map_err(ApiError::internal)?;
        let rows = if let Some(ref pat) = like_pat {
            tx.query(
                "SELECT project_id, session_id FROM sessions
                 WHERE tenant_id = $1 AND (session_id = $2 OR session_id LIKE $3 ESCAPE '\\')
                 ORDER BY project_id COLLATE \"C\" ASC, session_id COLLATE \"C\" ASC",
                &[&tenant_id, &session_id, pat],
            )
            .await
            .map_err(ApiError::internal)?
        } else {
            tx.query(
                "SELECT project_id, session_id FROM sessions
                 WHERE tenant_id = $1 AND session_id = $2
                 ORDER BY project_id COLLATE \"C\" ASC",
                &[&tenant_id, &session_id],
            )
            .await
            .map_err(ApiError::internal)?
        };
        let mut by_project: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in rows {
            let pid: String = row.get(0);
            let sid: String = row.get(1);
            if matches_target_or_fork(session_id, &sid) {
                by_project.entry(pid).or_default().push(sid);
            }
        }
        let mut retry_needed = false;
        for (project_id, mut sids) in by_project {
            let locked_set: HashSet<String> = sids.iter().cloned().collect();
            if !locked_set.contains(session_id) {
                sids.push(session_id.to_string());
            }
            if attempt == 2 {
                lock_all_64_project_shards(&tx, &project_id).await?;
            } else {
                let lock_refs: Vec<&str> = sids.iter().map(String::as_str).collect();
                lock_project_shards_in_order(&tx, &project_id, &lock_refs)
                    .await
                    .map_err(ApiError::internal)?;
            }
            let fresh_rows = if let Some(ref pat) = like_pat {
                tx.query(
                    "SELECT session_id FROM sessions
                     WHERE project_id = $1 AND (session_id = $2 OR session_id LIKE $3 ESCAPE '\\')
                     ORDER BY session_id COLLATE \"C\" ASC
                     FOR UPDATE",
                    &[&project_id, &session_id, pat],
                )
                .await
                .map_err(ApiError::internal)?
            } else {
                tx.query(
                    "SELECT session_id FROM sessions
                     WHERE project_id = $1 AND session_id = $2
                     FOR UPDATE",
                    &[&project_id, &session_id],
                )
                .await
                .map_err(ApiError::internal)?
            };
            let mut fresh_sids: Vec<String> = fresh_rows
                .into_iter()
                .map(|r| r.get::<_, String>(0))
                .filter(|sid| matches_target_or_fork(session_id, sid))
                .collect();
            let missed_lock = attempt < 2
                && fresh_sids
                    .iter()
                    .any(|sid| !locked_set.contains(sid) && sid != session_id);
            if missed_lock {
                retry_needed = true;
                break;
            }
            if !fresh_sids.iter().any(|s| s == session_id) {
                fresh_sids.push(session_id.to_string());
            }
            for sid in &fresh_sids {
                tx.execute(
                    "INSERT INTO retracted_sessions (project_id, session_id, retracted_at_ms)
                     VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                    &[&project_id, sid, &now],
                )
                .await
                .map_err(ApiError::internal)?;
                tx.execute(
                    "DELETE FROM sessions WHERE project_id = $1 AND session_id = $2",
                    &[&project_id, sid],
                )
                .await
                .map_err(ApiError::internal)?;
            }
        }
        if retry_needed {
            drop(tx);
            drop(db);
            continue;
        }
        tx.commit().await.map_err(ApiError::internal)?;
        return Ok(());
    }
    Ok(())
}
