use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, Notify};
use tokio_postgres::Transaction;

use crate::lineage::{WebhookLineageScope, correlate_webhook_heuristics};
use crate::lineage_query::correlate_webhook_linked_page;
use crate::state::{ApiError, AppState};

pub const DEFAULT_WEBHOOK_INLINE_BUDGET_MS: u64 = 1_500;
pub const MAX_WEBHOOK_INLINE_BUDGET_MS: u64 = 8_000;
pub const LINEAGE_JOB_LEASE_MS: i64 = 60_000;
pub const MAX_LINEAGE_JOB_ATTEMPTS: i32 = 8;
const LEASE_HEARTBEAT_SECS: u64 = 15;
const KMS_REVOKED_DEFER_MS: i64 = 30_000;
const WORKER_IDLE_POLL_MS: u64 = 500;

pub fn webhook_inline_budget(state: &AppState) -> Duration {
    if let Some(ms) = state.webhook_inline_budget_ms {
        return Duration::from_millis(ms.min(MAX_WEBHOOK_INLINE_BUDGET_MS));
    }
    let ms = std::env::var("RECALL_TEAM_WEBHOOK_INLINE_BUDGET_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.min(MAX_WEBHOOK_INLINE_BUDGET_MS))
        .unwrap_or(DEFAULT_WEBHOOK_INLINE_BUDGET_MS);
    Duration::from_millis(ms)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepOutcome {
    NoRunnableJob,
    SliceCompletedMoreRemains(i64),
    JobFinished(i64),
    JobRetryScheduled(i64),
    LeaseLost(i64),
}

struct ClaimedJob {
    id: i64,
    tenant_id: String,
    project_id: String,
    scope_json: String,
    after_linked_session_id: Option<String>,
    linked_done: bool,
    attempts: i32,
    lease_until_ms: i64,
}

fn retry_backoff_ms(attempts: i32) -> i64 {
    let shift = attempts.saturating_sub(1).clamp(0, 6) as u32;
    (1_000i64 << shift).min(60_000)
}

const DB_NOW_MS: &str = "(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT";

pub async fn enqueue_webhook_lineage_job(
    tx: &Transaction<'_>,
    tenant_id: &str,
    project_id: &str,
    scope: &WebhookLineageScope,
    _now: i64,
) -> Result<i64, ApiError> {
    let scope_json = serde_json::to_string(scope).map_err(ApiError::internal)?;
    let linked_done = scope.affected_pr_numbers.is_empty();
    let sql = format!(
        "INSERT INTO webhook_lineage_jobs (
            tenant_id, project_id, scope_json, after_linked_session_id,
            linked_done, status, attempts, next_run_at_ms, lease_until_ms,
            created_at_ms, updated_at_ms
         ) VALUES ($1, $2, $3, NULL, $4, 'pending', 0, {DB_NOW_MS}, NULL, {DB_NOW_MS}, {DB_NOW_MS})
         RETURNING id"
    );
    let row = tx
        .query_one(&sql, &[&tenant_id, &project_id, &scope_json, &linked_done])
        .await
        .map_err(ApiError::internal)?;
    Ok(row.get(0))
}

async fn claim_runnable_job(
    state: &AppState,
    target_job_id: Option<i64>,
) -> Result<Option<ClaimedJob>, ApiError> {
    let mut db = state.db.get().await.map_err(ApiError::internal)?;
    let tx = db.transaction().await.map_err(ApiError::internal)?;
    let expire_sql = format!(
        "UPDATE webhook_lineage_jobs
         SET status = 'failed', lease_until_ms = NULL,
             last_error = COALESCE(last_error, 'lease expired after maximum attempts'),
             updated_at_ms = {DB_NOW_MS}
         WHERE status = 'pending' AND attempts >= $1
           AND (lease_until_ms IS NULL OR lease_until_ms <= {DB_NOW_MS})"
    );
    tx.execute(&expire_sql, &[&MAX_LINEAGE_JOB_ATTEMPTS])
        .await
        .map_err(ApiError::internal)?;
    let claim_sql = format!(
        "UPDATE webhook_lineage_jobs
         SET lease_until_ms = GREATEST(COALESCE(lease_until_ms, 0) + 1, {DB_NOW_MS} + $1),
             attempts = attempts + 1,
             updated_at_ms = {DB_NOW_MS}
         WHERE id = (
             SELECT id FROM webhook_lineage_jobs
             WHERE ($2::BIGINT IS NULL OR id = $2)
               AND status = 'pending' AND attempts < $3
               AND next_run_at_ms <= {DB_NOW_MS}
               AND (lease_until_ms IS NULL OR lease_until_ms <= {DB_NOW_MS})
             ORDER BY next_run_at_ms ASC, id ASC
             FOR UPDATE SKIP LOCKED LIMIT 1
         )
         RETURNING id, tenant_id, project_id, scope_json,
                   after_linked_session_id, linked_done, attempts, lease_until_ms"
    );
    let row = tx
        .query_opt(
            &claim_sql,
            &[
                &LINEAGE_JOB_LEASE_MS,
                &target_job_id,
                &MAX_LINEAGE_JOB_ATTEMPTS,
            ],
        )
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(row.map(|r| ClaimedJob {
        id: r.get(0),
        tenant_id: r.get(1),
        project_id: r.get(2),
        scope_json: r.get(3),
        after_linked_session_id: r.get(4),
        linked_done: r.get(5),
        attempts: r.get(6),
        lease_until_ms: r.get(7),
    }))
}

struct HeartbeatGuard {
    stop_notify: Arc<Notify>,
    lease_mu: Arc<Mutex<i64>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl HeartbeatGuard {
    async fn stop(mut self, lost: &AtomicBool) -> Option<i64> {
        self.stop_notify.notify_one();
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
        (!lost.load(Ordering::SeqCst)).then_some(*self.lease_mu.lock().await)
    }
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.stop_notify.notify_one();
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

fn spawn_lease_heartbeat(
    state: &Arc<AppState>,
    job_id: i64,
    attempts: i32,
    initial_lease: i64,
) -> (HeartbeatGuard, Arc<AtomicBool>, Arc<Notify>) {
    let weak = Arc::downgrade(state);
    let lease_mu = Arc::new(Mutex::new(initial_lease));
    let lease_lost_flag = Arc::new(AtomicBool::new(false));
    let lease_lost_notify = Arc::new(Notify::new());
    let stop_notify = Arc::new(Notify::new());
    let lease_bg = Arc::clone(&lease_mu);
    let lost_flag_bg = Arc::clone(&lease_lost_flag);
    let lost_notify_bg = Arc::clone(&lease_lost_notify);
    let stop_bg = Arc::clone(&stop_notify);
    let handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(LEASE_HEARTBEAT_SECS));
        interval.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = stop_bg.notified() => break,
                _ = interval.tick() => {}
            }
            let Some(strong) = weak.upgrade() else {
                break;
            };
            let mut guard = lease_bg.lock().await;
            let cur_lease = *guard;
            let Ok(db) = strong.db.get().await else {
                continue;
            };
            let renew_sql = format!(
                "UPDATE webhook_lineage_jobs
                 SET lease_until_ms = GREATEST(lease_until_ms + 1, {DB_NOW_MS} + $4),
                     updated_at_ms = {DB_NOW_MS}
                 WHERE id = $1 AND status = 'pending' AND lease_until_ms = $2 AND attempts = $3
                 RETURNING lease_until_ms"
            );
            match db
                .query_opt(
                    &renew_sql,
                    &[&job_id, &cur_lease, &attempts, &LINEAGE_JOB_LEASE_MS],
                )
                .await
            {
                Ok(Some(row)) => *guard = row.get(0),
                Ok(None) => {
                    lost_flag_bg.store(true, Ordering::SeqCst);
                    lost_notify_bg.notify_one();
                    break;
                }
                Err(_) => {}
            }
        }
    });
    (
        HeartbeatGuard {
            stop_notify,
            lease_mu,
            handle: Some(handle),
        },
        lease_lost_flag,
        lease_lost_notify,
    )
}

async fn defer_revoked_job(
    state: &AppState,
    job_id: i64,
    lease_until: i64,
    attempts: i32,
) -> Result<StepOutcome, ApiError> {
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let sql = format!(
        "UPDATE webhook_lineage_jobs
         SET lease_until_ms = NULL, attempts = GREATEST(0, attempts - 1),
             next_run_at_ms = {DB_NOW_MS} + $2, last_error = 'tenant kms grant revoked',
             updated_at_ms = {DB_NOW_MS}
         WHERE id = $1 AND status = 'pending' AND lease_until_ms = $3 AND attempts = $4"
    );
    let rows = db
        .execute(
            &sql,
            &[&job_id, &KMS_REVOKED_DEFER_MS, &lease_until, &attempts],
        )
        .await
        .map_err(ApiError::internal)?;
    Ok(if rows == 1 {
        StepOutcome::JobRetryScheduled(job_id)
    } else {
        StepOutcome::LeaseLost(job_id)
    })
}

async fn finish_job(
    state: &AppState,
    job_id: i64,
    lease_until: i64,
    attempts: i32,
) -> Result<StepOutcome, ApiError> {
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let rows = db
        .execute(
            "DELETE FROM webhook_lineage_jobs
             WHERE id = $1 AND status = 'pending' AND lease_until_ms = $2 AND attempts = $3",
            &[&job_id, &lease_until, &attempts],
        )
        .await
        .map_err(ApiError::internal)?;
    Ok(if rows == 1 {
        StepOutcome::JobFinished(job_id)
    } else {
        StepOutcome::LeaseLost(job_id)
    })
}

async fn checkpoint_job_progress(
    state: &AppState,
    job_id: i64,
    lease_until: i64,
    attempts: i32,
    after_sid: Option<&str>,
    linked_done: bool,
) -> Result<StepOutcome, ApiError> {
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let sql = format!(
        "UPDATE webhook_lineage_jobs
         SET after_linked_session_id = $2, linked_done = $3, lease_until_ms = NULL,
             attempts = GREATEST(0, attempts - 1), next_run_at_ms = {DB_NOW_MS},
             updated_at_ms = {DB_NOW_MS}
         WHERE id = $1 AND status = 'pending' AND lease_until_ms = $4 AND attempts = $5"
    );
    let rows = db
        .execute(
            &sql,
            &[&job_id, &after_sid, &linked_done, &lease_until, &attempts],
        )
        .await
        .map_err(ApiError::internal)?;
    Ok(if rows == 1 {
        StepOutcome::SliceCompletedMoreRemains(job_id)
    } else {
        StepOutcome::LeaseLost(job_id)
    })
}

async fn record_job_failure(
    state: &AppState,
    job_id: i64,
    lease_until: i64,
    attempts: i32,
    force_fail: bool,
    err_msg: &str,
) -> Result<StepOutcome, ApiError> {
    let db = state.db.get().await.map_err(ApiError::internal)?;
    let truncated: String = err_msg.chars().take(400).collect();
    let rows = if force_fail || attempts >= MAX_LINEAGE_JOB_ATTEMPTS {
        let sql = format!(
            "UPDATE webhook_lineage_jobs
             SET status = 'failed', lease_until_ms = NULL, last_error = $2, updated_at_ms = {DB_NOW_MS}
             WHERE id = $1 AND status = 'pending' AND lease_until_ms = $3 AND attempts = $4"
        );
        db.execute(&sql, &[&job_id, &truncated, &lease_until, &attempts])
            .await
            .map_err(ApiError::internal)?
    } else {
        let backoff = retry_backoff_ms(attempts);
        let sql = format!(
            "UPDATE webhook_lineage_jobs
             SET lease_until_ms = NULL, next_run_at_ms = {DB_NOW_MS} + $2,
                 last_error = $3, updated_at_ms = {DB_NOW_MS}
             WHERE id = $1 AND status = 'pending' AND lease_until_ms = $4 AND attempts = $5"
        );
        db.execute(
            &sql,
            &[&job_id, &backoff, &truncated, &lease_until, &attempts],
        )
        .await
        .map_err(ApiError::internal)?
    };
    Ok(if rows == 1 {
        StepOutcome::JobRetryScheduled(job_id)
    } else {
        StepOutcome::LeaseLost(job_id)
    })
}

pub async fn step_lineage_job(
    state: &Arc<AppState>,
    target_job_id: Option<i64>,
) -> Result<StepOutcome, ApiError> {
    let Some(job) = claim_runnable_job(state, target_job_id).await? else {
        return Ok(StepOutcome::NoRunnableJob);
    };
    let (hb, lease_lost_flag, lease_lost_notify) =
        spawn_lease_heartbeat(state, job.id, job.attempts, job.lease_until_ms);

    let scope: WebhookLineageScope = match serde_json::from_str(&job.scope_json) {
        Ok(s) => s,
        Err(err) => {
            let Some(cur_lease) = hb.stop(&lease_lost_flag).await else {
                return Ok(StepOutcome::LeaseLost(job.id));
            };
            return record_job_failure(
                state,
                job.id,
                cur_lease,
                job.attempts,
                true,
                &format!("corrupt scope_json: {err}"),
            )
            .await;
        }
    };

    let proj_row = state
        .db
        .get()
        .await
        .map_err(ApiError::internal)?
        .query_opt(
            "SELECT t.kms_revoked, t.key_epoch, p.wrapped_dek
             FROM projects p JOIN tenants t ON t.id = p.tenant_id
             WHERE p.id = $1 AND p.tenant_id = $2",
            &[&job.project_id, &job.tenant_id],
        )
        .await
        .map_err(ApiError::internal)?;
    let Some(proj_row) = proj_row else {
        let Some(cur_lease) = hb.stop(&lease_lost_flag).await else {
            return Ok(StepOutcome::LeaseLost(job.id));
        };
        return finish_job(state, job.id, cur_lease, job.attempts).await;
    };
    let (kms_revoked, key_epoch, wrapped_dek): (bool, i64, Vec<u8>) =
        (proj_row.get(0), proj_row.get(1), proj_row.get(2));
    if kms_revoked {
        let Some(cur_lease) = hb.stop(&lease_lost_flag).await else {
            return Ok(StepOutcome::LeaseLost(job.id));
        };
        return defer_revoked_job(state, job.id, cur_lease, job.attempts).await;
    }

    if !job.linked_done && !scope.affected_pr_numbers.is_empty() {
        let work = correlate_webhook_linked_page(
            state,
            &job.tenant_id,
            kms_revoked,
            key_epoch,
            &job.project_id,
            &wrapped_dek,
            &scope.affected_pr_numbers,
            job.after_linked_session_id.as_deref(),
        );
        let page_res = tokio::select! {
            res = work => Some(res),
            _ = lease_lost_notify.notified() => None,
        };
        let (Some(cur_lease), Some(page_res)) = (hb.stop(&lease_lost_flag).await, page_res) else {
            return Ok(StepOutcome::LeaseLost(job.id));
        };
        return match page_res {
            Ok(next_cursor) => {
                let (cursor, done) = match next_cursor.as_deref() {
                    Some(c) => (Some(c), false),
                    None => (job.after_linked_session_id.as_deref(), true),
                };
                checkpoint_job_progress(state, job.id, cur_lease, job.attempts, cursor, done).await
            }
            Err(err) => {
                record_job_failure(state, job.id, cur_lease, job.attempts, false, &err.message)
                    .await
            }
        };
    }

    let heur_work = correlate_webhook_heuristics(
        state,
        &job.tenant_id,
        kms_revoked,
        key_epoch,
        &job.project_id,
        &wrapped_dek,
        &scope,
    );
    let heur_res = tokio::select! {
        res = heur_work => Some(res),
        _ = lease_lost_notify.notified() => None,
    };
    let (Some(cur_lease), Some(heur_res)) = (hb.stop(&lease_lost_flag).await, heur_res) else {
        return Ok(StepOutcome::LeaseLost(job.id));
    };
    match heur_res {
        Ok(()) => finish_job(state, job.id, cur_lease, job.attempts).await,
        Err(err) => {
            record_job_failure(state, job.id, cur_lease, job.attempts, false, &err.message).await
        }
    }
}

pub async fn drain_jobs_within_budget(
    state: &Arc<AppState>,
    job_ids: &[i64],
    budget: Duration,
) -> bool {
    if job_ids.is_empty() {
        return true;
    }
    if budget.is_zero() {
        state.lineage_notify.notify_one();
        return false;
    }
    let state_bg = Arc::clone(state);
    let ids_bg = job_ids.to_vec();
    let deadline = tokio::time::Instant::now() + budget;
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<bool>();
    tokio::spawn(async move {
        let mut all_done = true;
        for job_id in ids_bg {
            loop {
                if state_bg.is_shutting_down() || tokio::time::Instant::now() >= deadline {
                    all_done = false;
                    break;
                }
                match step_lineage_job(&state_bg, Some(job_id)).await {
                    Ok(StepOutcome::SliceCompletedMoreRemains(_)) => continue,
                    Ok(StepOutcome::JobFinished(_)) => break,
                    Ok(StepOutcome::NoRunnableJob | StepOutcome::LeaseLost(_)) => {
                        let unfinished = match state_bg.db.get().await {
                            Ok(db) => match db
                                .query_opt(
                                    "SELECT 1 FROM webhook_lineage_jobs WHERE id = $1",
                                    &[&job_id],
                                )
                                .await
                            {
                                Ok(row) => row.is_some(),
                                Err(_) => true,
                            },
                            Err(_) => true,
                        };
                        if unfinished {
                            all_done = false;
                        }
                        break;
                    }
                    Ok(StepOutcome::JobRetryScheduled(_)) | Err(_) => {
                        all_done = false;
                        break;
                    }
                }
            }
            if !all_done {
                break;
            }
        }
        if !all_done {
            state_bg.lineage_notify.notify_one();
        }
        let _ = done_tx.send(all_done);
    });
    match tokio::time::timeout_at(deadline, done_rx).await {
        Ok(Ok(done)) => done,
        _ => {
            state.lineage_notify.notify_one();
            false
        }
    }
}

pub fn ensure_lineage_worker_spawned(state: &Arc<AppState>) {
    if state
        .lineage_worker_started
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let weak = Arc::downgrade(state);
    let notify = Arc::clone(&state.lineage_notify);
    let mut stop_rx = state.subscribe_shutdown();
    let handle = tokio::spawn(async move {
        loop {
            let Some(strong) = weak.upgrade() else {
                break;
            };
            if strong.is_shutting_down() {
                break;
            }
            let mut progressed = false;
            while !strong.is_shutting_down() {
                match step_lineage_job(&strong, None).await {
                    Ok(
                        StepOutcome::SliceCompletedMoreRemains(_)
                        | StepOutcome::JobFinished(_)
                        | StepOutcome::JobRetryScheduled(_)
                        | StepOutcome::LeaseLost(_),
                    ) => {
                        progressed = true;
                    }
                    Ok(StepOutcome::NoRunnableJob) => break,
                    Err(err) => {
                        tracing::error!(error = %err.message, "webhook lineage worker error");
                        break;
                    }
                }
            }
            let stopping = strong.is_shutting_down();
            drop(strong);
            if stopping {
                break;
            }
            if progressed {
                continue;
            }
            tokio::select! {
                _ = notify.notified() => {}
                () = crate::shutdown::wait_for_shutdown_rx(&mut stop_rx) => break,
                _ = tokio::time::sleep(Duration::from_millis(WORKER_IDLE_POLL_MS)) => {}
            }
        }
    });
    state.register_bg_task(handle);
}
