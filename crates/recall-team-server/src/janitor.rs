use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::crypto::now_ms;
use crate::db::DbPool;
use crate::shutdown::wait_for_shutdown_rx;
use crate::state::AppState;

pub const JANITOR_LOCK_KEY: i64 = 8_192_004_719_283_746_102;
pub const JANITOR_BATCH_LIMIT: i64 = 5_000;
pub const JANITOR_RETENTION_DAYS: i64 = 30;
const DAY_MS: i64 = 86_400_000;
const JANITOR_INTERVAL: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct JanitorStats {
    pub web_sessions: u64,
    pub web_tickets: u64,
    pub webhook_deliveries: u64,
    pub invites: u64,
    pub retract_counts: u64,
    pub failed_lineage_jobs: u64,
}

pub async fn run_janitor_sweep_once(pool: &DbPool) -> Result<JanitorStats> {
    let mut db = pool.get().await.context("acquire db for janitor sweep")?;
    let tx = db
        .transaction()
        .await
        .context("begin janitor transaction")?;
    let acquired: bool = tx
        .query_one("SELECT pg_try_advisory_xact_lock($1)", &[&JANITOR_LOCK_KEY])
        .await
        .context("acquire janitor advisory lock")?
        .get(0);
    if !acquired {
        tx.commit().await.context("finish skipped janitor tx")?;
        return Ok(JanitorStats::default());
    }

    let now = now_ms();
    let cutoff_30d_ms = now.saturating_sub(JANITOR_RETENTION_DAYS * DAY_MS);
    let current_day = now / DAY_MS;
    let retract_cutoff_day = current_day - JANITOR_RETENTION_DAYS;

    let web_sessions = tx
        .execute(
            "DELETE FROM web_sessions
             WHERE ctid IN (
                 SELECT ctid FROM web_sessions
                 WHERE expires_at_ms <= $1
                 LIMIT $2
             )",
            &[&now, &JANITOR_BATCH_LIMIT],
        )
        .await
        .context("sweep expired web_sessions")?;

    let web_tickets = tx
        .execute(
            "DELETE FROM web_login_tickets
             WHERE ctid IN (
                 SELECT ctid FROM web_login_tickets
                 WHERE expires_at_ms <= $1
                 LIMIT $2
             )",
            &[&now, &JANITOR_BATCH_LIMIT],
        )
        .await
        .context("sweep expired web_login_tickets")?;

    let webhook_deliveries = tx
        .execute(
            "DELETE FROM webhook_deliveries
             WHERE ctid IN (
                 SELECT ctid FROM webhook_deliveries
                 WHERE received_at_ms <= $1
                 LIMIT $2
             )",
            &[&cutoff_30d_ms, &JANITOR_BATCH_LIMIT],
        )
        .await
        .context("sweep old webhook_deliveries")?;

    let invites = tx
        .execute(
            "DELETE FROM invites
             WHERE ctid IN (
                 SELECT ctid FROM invites
                 WHERE (consumed_at_ms IS NOT NULL AND consumed_at_ms <= $1)
                    OR expires_at_ms <= $1
                 LIMIT $2
             )",
            &[&cutoff_30d_ms, &JANITOR_BATCH_LIMIT],
        )
        .await
        .context("sweep old invites")?;

    let retract_counts = tx
        .execute(
            "DELETE FROM retract_daily_counts
             WHERE ctid IN (
                 SELECT ctid FROM retract_daily_counts
                 WHERE day_bucket <= $1
                 LIMIT $2
             )",
            &[&retract_cutoff_day, &JANITOR_BATCH_LIMIT],
        )
        .await
        .context("sweep old retract_daily_counts")?;

    let failed_lineage_jobs = tx
        .execute(
            "DELETE FROM webhook_lineage_jobs
             WHERE ctid IN (
                 SELECT ctid FROM webhook_lineage_jobs
                 WHERE status = 'failed' AND updated_at_ms <= $1
                 LIMIT $2
             )",
            &[&cutoff_30d_ms, &JANITOR_BATCH_LIMIT],
        )
        .await
        .context("sweep old failed webhook_lineage_jobs")?;

    tx.commit().await.context("commit janitor transaction")?;

    Ok(JanitorStats {
        web_sessions,
        web_tickets,
        webhook_deliveries,
        invites,
        retract_counts,
        failed_lineage_jobs,
    })
}

pub fn spawn_janitor(pool: DbPool) {
    tokio::spawn(async move {
        let mut ticker = interval_at(Instant::now() + JANITOR_INTERVAL, JANITOR_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            if let Err(err) = run_janitor_sweep_once(&pool).await {
                tracing::error!(error = %format!("{err:#}"), "janitor sweep error");
            }
        }
    });
}

pub fn spawn_janitor_for_state(state: &Arc<AppState>) {
    let weak = Arc::downgrade(state);
    let pool = state.db.clone();
    let mut stop_rx = state.subscribe_shutdown();
    let handle = tokio::spawn(async move {
        let mut ticker = interval_at(Instant::now() + JANITOR_INTERVAL, JANITOR_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = wait_for_shutdown_rx(&mut stop_rx) => break,
                _ = ticker.tick() => {}
            }
            if weak.upgrade().is_none_or(|s| s.is_shutting_down()) {
                break;
            }
            if let Err(err) = run_janitor_sweep_once(&pool).await {
                tracing::error!(error = %format!("{err:#}"), "janitor sweep error");
            }
        }
    });
    state.register_bg_task(handle);
}
