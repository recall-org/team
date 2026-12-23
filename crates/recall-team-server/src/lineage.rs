use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::http::StatusCode;
use team_proto::tokenizer::hmac_observation_hash_i64;
use tokio_postgres::Transaction;

use crate::crypto::now_ms;
use crate::lineage_score::{DAY_MS, is_generic_branch, strip_branch_ref};
use crate::lineage_sync::correlate_lineage_inner;
use crate::state::{ApiError, AppState};

const MAX_WEBHOOK_SIGNAL_CANDIDATES: i64 = 500;
const MAX_WEBHOOK_WINDOW_CANDIDATES: i64 = 500;
const MAX_WEBHOOK_STALE_CANDIDATES: i64 = 200;
const MAX_WEBHOOK_TOTAL_CANDIDATES: usize = 1_000;

fn push_bounded(candidates: &mut BTreeSet<String>, session_id: String) {
    if candidates.len() < MAX_WEBHOOK_TOTAL_CANDIDATES {
        candidates.insert(session_id);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrLinkState {
    pub(crate) confidence_tier: String,
    pub(crate) confidence_score: i32,
    pub(crate) matched_signals: Vec<String>,
    pub(crate) matched_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommitLinkState {
    pub(crate) pr_number: Option<i64>,
    pub(crate) confidence_tier: String,
    pub(crate) confidence_score: i32,
}

pub(crate) struct ComputedSessionLineage {
    pub(crate) session_id: String,
    pub(crate) pr_links: BTreeMap<i64, PrLinkState>,
    pub(crate) commit_links: BTreeMap<String, CommitLinkState>,
    pub(crate) badge: Option<String>,
    pub(crate) merged_default: bool,
    pub(crate) web_url: String,
    pub(crate) links_changed: bool,
    pub(crate) commits_changed: bool,
    pub(crate) meta_changed: bool,
}

pub(crate) async fn apply_dirty_lineage(
    tx: &Transaction<'_>,
    project_id: &str,
    now: i64,
    dirty: &[ComputedSessionLineage],
) -> Result<(), ApiError> {
    for item in dirty {
        if item.links_changed {
            tx.execute(
                "DELETE FROM session_lineage_links WHERE project_id = $1 AND session_id = $2",
                &[&project_id, &item.session_id],
            )
            .await
            .map_err(ApiError::internal)?;
            for (&pr_number, link) in &item.pr_links {
                tx.execute(
                    "INSERT INTO session_lineage_links (
                        project_id, session_id, pr_number, confidence_tier,
                        confidence_score, matched_signals, matched_files, updated_at_ms
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                     ON CONFLICT (project_id, session_id, pr_number) DO UPDATE SET
                        confidence_tier = EXCLUDED.confidence_tier,
                        confidence_score = EXCLUDED.confidence_score,
                        matched_signals = EXCLUDED.matched_signals,
                        matched_files = EXCLUDED.matched_files,
                        updated_at_ms = EXCLUDED.updated_at_ms",
                    &[
                        &project_id,
                        &item.session_id,
                        &pr_number,
                        &link.confidence_tier,
                        &link.confidence_score,
                        &link.matched_signals,
                        &link.matched_files,
                        &now,
                    ],
                )
                .await
                .map_err(ApiError::internal)?;
            }
        }

        if item.commits_changed {
            tx.execute(
                "DELETE FROM session_commit_links WHERE project_id = $1 AND session_id = $2",
                &[&project_id, &item.session_id],
            )
            .await
            .map_err(ApiError::internal)?;
            for (sha, link) in &item.commit_links {
                tx.execute(
                    "INSERT INTO session_commit_links (
                        project_id, commit_sha, session_id, pr_number,
                        confidence_tier, confidence_score, updated_at_ms
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                     ON CONFLICT (project_id, commit_sha, session_id) DO UPDATE SET
                        pr_number = COALESCE(EXCLUDED.pr_number, session_commit_links.pr_number),
                        confidence_tier = EXCLUDED.confidence_tier,
                        confidence_score = EXCLUDED.confidence_score,
                        updated_at_ms = EXCLUDED.updated_at_ms",
                    &[
                        &project_id,
                        &sha,
                        &item.session_id,
                        &link.pr_number,
                        &link.confidence_tier,
                        &link.confidence_score,
                        &now,
                    ],
                )
                .await
                .map_err(ApiError::internal)?;
            }
        }

        if item.meta_changed {
            tx.execute(
                "UPDATE sessions
                 SET outcome_badge = $3,
                     is_merged_pr = $4,
                     web_url = $5
                 WHERE project_id = $1 AND session_id = $2",
                &[
                    &project_id,
                    &item.session_id,
                    &item.badge,
                    &item.merged_default,
                    &item.web_url,
                ],
            )
            .await
            .map_err(ApiError::internal)?;
        }
    }
    Ok(())
}

const GENERIC_BRANCH_EXCLUSIONS: &[&str] = &[
    "",
    "HEAD",
    "main",
    "master",
    "trunk",
    "develop",
    "dev",
    "staging",
    "production",
    "prod",
    "refs/heads/main",
    "refs/heads/master",
    "refs/heads/trunk",
    "refs/heads/develop",
    "refs/heads/dev",
    "refs/heads/staging",
    "refs/heads/production",
    "refs/heads/prod",
    "origin/main",
    "origin/master",
    "origin/trunk",
    "origin/develop",
    "origin/dev",
    "origin/staging",
    "origin/production",
    "origin/prod",
];

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct WebhookLineageScope {
    pub affected_pr_numbers: Vec<i64>,
    pub branches: Vec<String>,
    pub base_branch: String,
    pub commit_shas: Vec<String>,
    pub window_start_ms: Option<i64>,
    pub window_end_ms: Option<i64>,
    pub observation_urls: Vec<String>,
}

pub async fn correlate_project_lineage(
    state: &Arc<AppState>,
    tenant_id: &str,
    tenant_kms_revoked: bool,
    project_id: &str,
    wrapped_dek: &[u8],
) -> Result<(), ApiError> {
    correlate_lineage_inner(
        state,
        tenant_id,
        tenant_kms_revoked,
        0,
        project_id,
        wrapped_dek,
        None,
    )
    .await
}

pub async fn correlate_sessions_lineage(
    state: &Arc<AppState>,
    tenant_id: &str,
    tenant_kms_revoked: bool,
    tenant_key_epoch: i64,
    project_id: &str,
    wrapped_dek: &[u8],
    session_ids: &[String],
) -> Result<(), ApiError> {
    if session_ids.is_empty() {
        return Ok(());
    }
    correlate_lineage_inner(
        state,
        tenant_id,
        tenant_kms_revoked,
        tenant_key_epoch,
        project_id,
        wrapped_dek,
        Some(session_ids),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn correlate_webhook_heuristics(
    state: &Arc<AppState>,
    tenant_id: &str,
    tenant_kms_revoked: bool,
    tenant_key_epoch: i64,
    project_id: &str,
    wrapped_dek: &[u8],
    scope: &WebhookLineageScope,
) -> Result<(), ApiError> {
    if tenant_kms_revoked {
        return Ok(());
    }
    let dek = state
        .unwrap_project_dek_epoch(
            tenant_id,
            tenant_kms_revoked,
            tenant_key_epoch,
            project_id,
            wrapped_dek,
        )
        .map_err(|err| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "kms_unavailable",
                err.to_string(),
            )
        })?;

    let mut candidates = BTreeSet::new();
    let now = now_ms();
    let stale_cutoff = now.saturating_sub(7 * DAY_MS);

    let mut branch_variants = BTreeSet::new();
    for raw in &scope.branches {
        if !is_generic_branch(raw, &scope.base_branch) {
            let clean = strip_branch_ref(raw);
            if !clean.is_empty() {
                branch_variants.insert(clean.to_string());
                branch_variants.insert(format!("refs/heads/{clean}"));
                branch_variants.insert(format!("origin/{clean}"));
            }
        }
    }
    let branch_vec: Vec<String> = branch_variants.into_iter().collect();

    let mut sha7s = BTreeSet::new();
    for raw in &scope.commit_shas {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.len() >= 7 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            sha7s.insert(lower[..7].to_string());
        }
    }
    let sha7_vec: Vec<String> = sha7s.into_iter().collect();

    let mut obs_hash_set: BTreeSet<i64> = BTreeSet::new();
    for sha7 in &sha7_vec {
        obs_hash_set.insert(hmac_observation_hash_i64(&dek, &format!("obs:sha7:{sha7}")));
    }
    for &pr_num in &scope.affected_pr_numbers {
        obs_hash_set.insert(hmac_observation_hash_i64(
            &dek,
            &format!("obs:pull:{pr_num}"),
        ));
    }
    for url in &scope.observation_urls {
        let trimmed = url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            obs_hash_set.insert(hmac_observation_hash_i64(
                &dek,
                &format!("obs:url:{trimmed}"),
            ));
        }
    }
    let obs_hashes: Vec<i64> = obs_hash_set.into_iter().collect();

    {
        let db = state.db.get().await.map_err(ApiError::internal)?;

        let effective_default_branch = db
            .query_opt(
                "SELECT base_branch
                 FROM project_pull_requests
                 WHERE project_id = $1 AND is_default_branch = TRUE
                 LIMIT 1",
                &[&project_id],
            )
            .await
            .map_err(ApiError::internal)?
            .map(|r| r.get::<_, String>(0))
            .unwrap_or_else(|| "main".to_string());
        let mut generic_exclusions: Vec<String> = GENERIC_BRANCH_EXCLUSIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let default_clean = strip_branch_ref(&effective_default_branch);
        if !default_clean.is_empty() {
            generic_exclusions.push(default_clean.to_string());
            generic_exclusions.push(format!("refs/heads/{default_clean}"));
            generic_exclusions.push(format!("origin/{default_clean}"));
        }

        let affected_prs = &scope.affected_pr_numbers;
        if !branch_vec.is_empty() && candidates.len() < MAX_WEBHOOK_TOTAL_CANDIDATES {
            let rows = db
                .query(
                    "SELECT s.session_id
                     FROM sessions s
                     WHERE s.project_id = $1
                       AND s.retract_state = 'active'
                       AND s.git_branch = ANY($2::TEXT[])
                       AND (cardinality($3::BIGINT[]) = 0 OR NOT EXISTS (
                           SELECT 1 FROM session_lineage_links l
                           WHERE l.project_id = $1 AND l.session_id = s.session_id
                             AND l.pr_number = ANY($3::BIGINT[])
                       ))
                     ORDER BY COALESCE(s.updated_at, s.started_at) DESC, s.session_id ASC
                     LIMIT $4",
                    &[
                        &project_id,
                        &branch_vec,
                        &affected_prs,
                        &MAX_WEBHOOK_SIGNAL_CANDIDATES,
                    ],
                )
                .await
                .map_err(ApiError::internal)?;
            for row in rows {
                push_bounded(&mut candidates, row.get::<_, String>(0));
            }
        }

        if !sha7_vec.is_empty() && candidates.len() < MAX_WEBHOOK_TOTAL_CANDIDATES {
            let rows = db
                .query(
                    "SELECT s.session_id
                     FROM sessions s
                     WHERE s.project_id = $1
                       AND s.retract_state = 'active'
                       AND s.head_commit IS NOT NULL
                       AND LOWER(LEFT(s.head_commit, 7)) = ANY($2::TEXT[])
                       AND (cardinality($3::BIGINT[]) = 0 OR NOT EXISTS (
                           SELECT 1 FROM session_lineage_links l
                           WHERE l.project_id = $1 AND l.session_id = s.session_id
                             AND l.pr_number = ANY($3::BIGINT[])
                       ))
                     ORDER BY COALESCE(s.updated_at, s.started_at) DESC, s.session_id ASC
                     LIMIT $4",
                    &[
                        &project_id,
                        &sha7_vec,
                        &affected_prs,
                        &MAX_WEBHOOK_SIGNAL_CANDIDATES,
                    ],
                )
                .await
                .map_err(ApiError::internal)?;
            for row in rows {
                push_bounded(&mut candidates, row.get::<_, String>(0));
            }
        }

        if !obs_hashes.is_empty() && candidates.len() < MAX_WEBHOOK_TOTAL_CANDIDATES {
            let rows = db
                .query(
                    "SELECT DISTINCT si.session_id
                     FROM session_search_index si
                     JOIN sessions s
                       ON s.project_id = si.project_id AND s.session_id = si.session_id
                     WHERE si.project_id = $1
                       AND si.blind_hashes && $2::BIGINT[]
                       AND s.retract_state = 'active'
                       AND (cardinality($3::BIGINT[]) = 0 OR NOT EXISTS (
                           SELECT 1 FROM session_lineage_links l
                           WHERE l.project_id = $1 AND l.session_id = s.session_id
                             AND l.pr_number = ANY($3::BIGINT[])
                       ))
                     ORDER BY si.session_id ASC
                     LIMIT $4",
                    &[
                        &project_id,
                        &obs_hashes,
                        &affected_prs,
                        &MAX_WEBHOOK_SIGNAL_CANDIDATES,
                    ],
                )
                .await
                .map_err(ApiError::internal)?;
            for row in rows {
                push_bounded(&mut candidates, row.get::<_, String>(0));
            }
        }

        if let (Some(win_start), Some(win_end)) = (scope.window_start_ms, scope.window_end_ms)
            && candidates.len() < MAX_WEBHOOK_TOTAL_CANDIDATES
        {
            let min_updated_ms = win_start.saturating_sub(15 * DAY_MS);
            let max_started_ms = win_end.saturating_add(2 * DAY_MS);
            let rows = db
                .query(
                    "SELECT s.session_id
                     FROM sessions s
                     WHERE s.project_id = $1
                       AND s.retract_state = 'active'
                       AND (cardinality($5::BIGINT[]) = 0 OR NOT EXISTS (
                           SELECT 1 FROM session_lineage_links l
                           WHERE l.project_id = $1 AND l.session_id = s.session_id
                             AND l.pr_number = ANY($5::BIGINT[])
                       ))
                       AND (CASE
                                WHEN COALESCE(s.updated_at, s.started_at) > 0 AND COALESCE(s.updated_at, s.started_at) < 100000000000
                                THEN COALESCE(s.updated_at, s.started_at) * 1000
                                ELSE COALESCE(s.updated_at, s.started_at)
                            END) >= $2
                       AND (CASE
                                WHEN s.started_at > 0 AND s.started_at < 100000000000
                                THEN s.started_at * 1000
                                ELSE s.started_at
                            END) <= $3
                     ORDER BY (CASE
                                   WHEN COALESCE(s.updated_at, s.started_at) > 0 AND COALESCE(s.updated_at, s.started_at) < 100000000000
                                   THEN COALESCE(s.updated_at, s.started_at) * 1000
                                   ELSE COALESCE(s.updated_at, s.started_at)
                               END) DESC, s.session_id ASC
                     LIMIT $4",
                    &[
                        &project_id,
                        &min_updated_ms,
                        &max_started_ms,
                        &MAX_WEBHOOK_WINDOW_CANDIDATES,
                        &affected_prs,
                    ],
                )
                .await
                .map_err(ApiError::internal)?;
            for row in rows {
                push_bounded(&mut candidates, row.get::<_, String>(0));
            }
        }

        if candidates.len() < MAX_WEBHOOK_TOTAL_CANDIDATES {
            let stale_rows = db
                .query(
                    "SELECT s.session_id
                     FROM sessions s
                     WHERE s.project_id = $1
                       AND s.retract_state = 'active'
                       AND s.outcome_badge IS NULL
                       AND s.git_branch IS NOT NULL
                       AND NOT (s.git_branch = ANY($2::TEXT[]))
                       AND (cardinality($5::BIGINT[]) = 0 OR NOT EXISTS (
                           SELECT 1 FROM session_lineage_links l
                           WHERE l.project_id = $1 AND l.session_id = s.session_id
                             AND l.pr_number = ANY($5::BIGINT[])
                       ))
                       AND (CASE
                                WHEN COALESCE(s.updated_at, s.started_at) > 0 AND COALESCE(s.updated_at, s.started_at) < 100000000000
                                THEN COALESCE(s.updated_at, s.started_at) * 1000
                                ELSE COALESCE(s.updated_at, s.started_at)
                            END) < $3
                     ORDER BY (CASE
                                   WHEN COALESCE(s.updated_at, s.started_at) > 0 AND COALESCE(s.updated_at, s.started_at) < 100000000000
                                   THEN COALESCE(s.updated_at, s.started_at) * 1000
                                   ELSE COALESCE(s.updated_at, s.started_at)
                               END) DESC, s.session_id ASC
                     LIMIT $4",
                    &[
                        &project_id,
                        &generic_exclusions,
                        &stale_cutoff,
                        &MAX_WEBHOOK_STALE_CANDIDATES,
                        &affected_prs,
                    ],
                )
                .await
                .map_err(ApiError::internal)?;
            for row in stale_rows {
                push_bounded(&mut candidates, row.get::<_, String>(0));
            }
        }
    }

    if candidates.is_empty() {
        return Ok(());
    }
    let session_ids: Vec<String> = candidates.into_iter().collect();
    for chunk in session_ids.chunks(250) {
        correlate_lineage_inner(
            state,
            tenant_id,
            tenant_kms_revoked,
            tenant_key_epoch,
            project_id,
            wrapped_dek,
            Some(chunk),
        )
        .await?;
    }
    Ok(())
}
