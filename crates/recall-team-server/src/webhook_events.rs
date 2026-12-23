use std::collections::BTreeSet;

use team_proto::tokenizer::normalize_file_path;
use tokio_postgres::Transaction;

use crate::crypto::now_ms;
use crate::lineage::WebhookLineageScope;
use crate::lineage_queue::enqueue_webhook_lineage_job;
use crate::lineage_score::{
    DAY_MS, HOUR_MS, detect_and_mark_reverted_pr, extract_reverted_commit_sha, is_generic_branch,
    parse_rfc3339_ms,
};
use crate::state::ApiError;
pub use crate::webhook_payloads::*;

struct MatchedProject {
    project_id: String,
    tenant_id: String,
}

async fn resolve_webhook_projects(
    tx: &Transaction<'_>,
    scoped_tenant: Option<&str>,
    remotes: &[String],
) -> Result<Vec<MatchedProject>, ApiError> {
    if remotes.is_empty() {
        return Ok(Vec::new());
    }
    let rows = if let Some(tid) = scoped_tenant {
        tx.query(
            "SELECT DISTINCT p.id, p.tenant_id
             FROM projects p
             LEFT JOIN project_aliases pa ON pa.project_id = p.id AND pa.tenant_id = p.tenant_id
             WHERE p.tenant_id = $1
               AND (p.canonical_remote = ANY($2::TEXT[]) OR pa.normalized_remote = ANY($2::TEXT[]))
             ORDER BY p.id ASC",
            &[&tid, &remotes],
        )
        .await
        .map_err(ApiError::internal)?
    } else {
        tx.query(
            "SELECT DISTINCT p.id, p.tenant_id
             FROM projects p
             LEFT JOIN project_aliases pa ON pa.project_id = p.id AND pa.tenant_id = p.tenant_id
             WHERE p.canonical_remote = ANY($1::TEXT[]) OR pa.normalized_remote = ANY($1::TEXT[])
             ORDER BY p.id ASC",
            &[&remotes],
        )
        .await
        .map_err(ApiError::internal)?
    };
    let matched: Vec<MatchedProject> = rows
        .into_iter()
        .map(|r| MatchedProject {
            project_id: r.get(0),
            tenant_id: r.get(1),
        })
        .collect();
    if !matched.is_empty() {
        let ids: Vec<&str> = matched.iter().map(|m| m.project_id.as_str()).collect();
        tx.query(
            "SELECT id FROM projects WHERE id = ANY($1::TEXT[]) ORDER BY id ASC FOR NO KEY UPDATE",
            &[&ids],
        )
        .await
        .map_err(ApiError::internal)?;
    }
    Ok(matched)
}

pub async fn handle_push_event(
    tx: &Transaction<'_>,
    scoped_tenant: Option<&str>,
    payload: PushWebhookPayload,
) -> Result<(usize, Vec<i64>), ApiError> {
    let remotes = payload.repository.normalized_candidates();
    let projects = resolve_webhook_projects(tx, scoped_tenant, &remotes).await?;
    let branch = payload
        .git_ref
        .strip_prefix("refs/heads/")
        .map(str::to_string);
    let default_branch = payload
        .repository
        .default_branch
        .as_deref()
        .unwrap_or("main");
    let now = now_ms();
    let mut job_ids = Vec::with_capacity(projects.len());

    for project in &projects {
        let mut affected_prs = BTreeSet::new();
        let mut commit_shas = Vec::new();
        let mut min_ts: Option<i64> = None;
        let mut max_ts: Option<i64> = None;
        let mut branches = BTreeSet::new();
        if let Some(b) = &branch {
            branches.insert(b.clone());
        }
        for commit in &payload.commits {
            let sha = commit.id.trim().to_ascii_lowercase();
            if sha.len() < 7 {
                continue;
            }
            commit_shas.push(sha.clone());
            let files: Vec<String> = commit
                .added
                .iter()
                .chain(commit.modified.iter())
                .chain(commit.removed.iter())
                .map(|p| normalize_file_path(p))
                .filter(|p| !p.is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let committed_at = commit
                .timestamp
                .as_deref()
                .and_then(parse_rfc3339_ms)
                .unwrap_or(now);
            min_ts = Some(min_ts.map_or(committed_at, |cur| cur.min(committed_at)));
            max_ts = Some(max_ts.map_or(committed_at, |cur| cur.max(committed_at)));
            tx.execute(
                    "INSERT INTO project_commits (
                        project_id, commit_sha, branch, message, touched_files, committed_at_ms
                     ) VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT (project_id, commit_sha) DO UPDATE SET
                        branch = COALESCE(EXCLUDED.branch, project_commits.branch),
                        message = CASE WHEN EXCLUDED.message <> '' THEN EXCLUDED.message ELSE project_commits.message END,
                        touched_files = ARRAY(
                            SELECT DISTINCT f FROM unnest(project_commits.touched_files || EXCLUDED.touched_files) AS f
                        ),
                        committed_at_ms = EXCLUDED.committed_at_ms",
                    &[
                        &project.project_id,
                        &sha,
                        &branch,
                        &commit.message,
                        &files,
                        &committed_at,
                    ],
                )
                .await
                .map_err(ApiError::internal)?;

            if !files.is_empty()
                && let Some(b) = &branch
            {
                let touched_rows = if is_generic_branch(b, default_branch) {
                    tx.query(
                            "UPDATE project_pull_requests
                             SET touched_files = ARRAY(
                                 SELECT DISTINCT f FROM unnest(touched_files || $2::TEXT[]) AS f
                             )
                             WHERE project_id = $1
                               AND (
                                   (LOWER(LEFT(head_sha, 7)) = LEFT($3, 7) AND head_sha = $3)
                                   OR (
                                       merge_commit_sha IS NOT NULL
                                       AND LOWER(LEFT(merge_commit_sha, 7)) = LEFT($3, 7)
                                       AND merge_commit_sha = $3
                                   )
                               )
                             RETURNING pr_number, head_branch, opened_at_ms, COALESCE(merged_at_ms, updated_at_ms)",
                            &[&project.project_id, &files, &sha],
                        )
                        .await
                        .map_err(ApiError::internal)?
                } else {
                    tx.query(
                            "UPDATE project_pull_requests
                             SET touched_files = ARRAY(
                                 SELECT DISTINCT f FROM unnest(touched_files || $3::TEXT[]) AS f
                             )
                             WHERE project_id = $1
                               AND (
                                   (state = 'open' AND head_branch = $2)
                                   OR (LOWER(LEFT(head_sha, 7)) = LEFT($4, 7) AND head_sha = $4)
                                   OR (
                                       merge_commit_sha IS NOT NULL
                                       AND LOWER(LEFT(merge_commit_sha, 7)) = LEFT($4, 7)
                                       AND merge_commit_sha = $4
                                   )
                               )
                             RETURNING pr_number, head_branch, opened_at_ms, COALESCE(merged_at_ms, updated_at_ms)",
                            &[&project.project_id, b, &files, &sha],
                        )
                        .await
                        .map_err(ApiError::internal)?
                };
                for row in touched_rows {
                    affected_prs.insert(row.get::<_, i64>(0));
                    branches.insert(row.get::<_, String>(1));
                    let o: i64 = row.get(2);
                    let e: i64 = row.get(3);
                    min_ts = Some(min_ts.map_or(o, |cur| cur.min(o)));
                    max_ts = Some(max_ts.map_or(e, |cur| cur.max(e)));
                }
            }

            if branch.as_deref() == Some(default_branch)
                && let Some(reverted_sha) = extract_reverted_commit_sha(&commit.message)
            {
                let reverted_rows = tx
                    .query(
                        "UPDATE project_pull_requests
                             SET superseded_by_pr = COALESCE(superseded_by_pr, 0)
                             WHERE project_id = $1 AND state = 'merged'
                               AND (
                                   (
                                       merge_commit_sha IS NOT NULL
                                       AND LOWER(LEFT(merge_commit_sha, 7)) = LEFT($2, 7)
                                       AND LOWER(merge_commit_sha) LIKE $2 || '%'
                                   )
                                   OR (
                                       LOWER(LEFT(head_sha, 7)) = LEFT($2, 7)
                                       AND LOWER(head_sha) LIKE $2 || '%'
                                   )
                               )
                             RETURNING pr_number",
                        &[&project.project_id, &reverted_sha],
                    )
                    .await
                    .map_err(ApiError::internal)?;
                for row in reverted_rows {
                    affected_prs.insert(row.get::<_, i64>(0));
                }
            }
        }
        let scope = WebhookLineageScope {
            affected_pr_numbers: affected_prs.into_iter().collect(),
            branches: branches.into_iter().collect(),
            base_branch: default_branch.to_string(),
            commit_shas,
            window_start_ms: min_ts,
            window_end_ms: max_ts,
            observation_urls: Vec::new(),
        };
        let job_id =
            enqueue_webhook_lineage_job(tx, &project.tenant_id, &project.project_id, &scope, now)
                .await?;
        job_ids.push(job_id);
    }
    Ok((projects.len(), job_ids))
}

pub async fn handle_pull_request_event(
    tx: &Transaction<'_>,
    scoped_tenant: Option<&str>,
    payload: PullRequestWebhookPayload,
) -> Result<(usize, Vec<i64>), ApiError> {
    let remotes = payload.repository.normalized_candidates();
    let projects = resolve_webhook_projects(tx, scoped_tenant, &remotes).await?;
    let pr = payload.pull_request;
    let default_branch = payload
        .repository
        .default_branch
        .as_deref()
        .unwrap_or("main");
    let state_str = if pr.merged {
        "merged"
    } else if pr.state.eq_ignore_ascii_case("open") {
        "open"
    } else {
        "closed"
    };
    let is_default_branch = pr.base.branch == default_branch;
    let now = now_ms();
    let opened_at = pr
        .created_at
        .as_deref()
        .and_then(parse_rfc3339_ms)
        .unwrap_or(now);
    let updated_at = pr
        .updated_at
        .as_deref()
        .and_then(parse_rfc3339_ms)
        .unwrap_or(now);
    let merged_at = if pr.merged {
        Some(
            pr.merged_at
                .as_deref()
                .and_then(parse_rfc3339_ms)
                .unwrap_or(updated_at),
        )
    } else {
        None
    };
    let head_sha = pr.head.sha.trim().to_ascii_lowercase();
    let merge_sha = if pr.merged {
        pr.merge_commit_sha
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let files: BTreeSet<String> = pr
        .changed_files_paths
        .iter()
        .chain(pr.files.iter().map(|f| &f.filename))
        .map(|f| normalize_file_path(f))
        .filter(|f| !f.is_empty())
        .collect();
    let body_text = pr.body.as_deref().unwrap_or("");
    let mut job_ids = Vec::with_capacity(projects.len());

    for project in &projects {
        let pr_end = merged_at.unwrap_or(updated_at);
        let min_commit_ms = opened_at.saturating_sub(14 * DAY_MS);
        let max_commit_ms = pr_end.saturating_add(2 * HOUR_MS);
        let is_open = state_str == "open";
        let commit_file_rows = if is_generic_branch(&pr.head.branch, &pr.base.branch) {
            tx.query(
                "SELECT touched_files FROM project_commits
                     WHERE project_id = $1 AND (commit_sha = $2 OR commit_sha = $3)",
                &[
                    &project.project_id,
                    &head_sha,
                    &merge_sha.as_deref().unwrap_or(""),
                ],
            )
            .await
            .map_err(ApiError::internal)?
        } else {
            tx.query(
                "SELECT touched_files FROM project_commits
                     WHERE project_id = $1
                       AND (
                           commit_sha = $3
                           OR commit_sha = $4
                           OR (
                               branch = $2
                               AND (pr_number IS NULL OR pr_number = $5)
                               AND committed_at_ms >= $6
                               AND ($7 OR committed_at_ms <= $8)
                           )
                       )",
                &[
                    &project.project_id,
                    &pr.head.branch,
                    &head_sha,
                    &merge_sha.as_deref().unwrap_or(""),
                    &pr.number,
                    &min_commit_ms,
                    &is_open,
                    &max_commit_ms,
                ],
            )
            .await
            .map_err(ApiError::internal)?
        };
        let mut proj_files = files.clone();
        for row in commit_file_rows {
            let cfiles: Vec<String> = row.get(0);
            for f in cfiles {
                let norm = normalize_file_path(&f);
                if !norm.is_empty() {
                    proj_files.insert(norm);
                }
            }
        }
        let files_vec: Vec<String> = proj_files.into_iter().collect();

        let reverts_pr = if state_str == "merged" && is_default_branch {
            detect_and_mark_reverted_pr(
                tx,
                &project.project_id,
                pr.number,
                &pr.head.branch,
                &pr.title,
                body_text,
            )
            .await?
        } else {
            None
        };

        let persisted_pr = tx
            .query_one(
                UPSERT_PULL_REQUEST_SQL,
                &[
                    &project.project_id,
                    &pr.number,
                    &pr.title,
                    &state_str,
                    &pr.head.branch,
                    &pr.base.branch,
                    &head_sha,
                    &merge_sha,
                    &is_default_branch,
                    &reverts_pr,
                    &files_vec,
                    &pr.html_url,
                    &opened_at,
                    &updated_at,
                    &merged_at,
                ],
            )
            .await
            .map_err(ApiError::internal)?;
        let persisted_opened_at: i64 = persisted_pr.get(0);
        let persisted_end_at: i64 = persisted_pr.get(1);
        let persisted_merge_sha: Option<String> = persisted_pr.get(2);
        let persisted_html_url: Option<String> = persisted_pr.get(3);
        let persisted_head_branch: String = persisted_pr.get(4);
        let persisted_base_branch: String = persisted_pr.get(5);
        let persisted_head_sha: String = persisted_pr.get(6);

        if state_str == "merged"
            && let Some(msha) = persisted_merge_sha.as_deref()
            && merge_sha.as_deref() == Some(msha)
        {
            tx.execute(
                    "INSERT INTO project_commits (
                        project_id, commit_sha, branch, pr_number, message, touched_files, committed_at_ms
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                     ON CONFLICT (project_id, commit_sha) DO UPDATE SET
                        pr_number = EXCLUDED.pr_number,
                        touched_files = ARRAY(
                            SELECT DISTINCT f FROM unnest(project_commits.touched_files || EXCLUDED.touched_files) AS f
                        )",
                    &[
                        &project.project_id,
                        &msha,
                        &Some(pr.base.branch.clone()),
                        &Some(pr.number),
                        &pr.title,
                        &files_vec,
                        &merged_at.unwrap_or(updated_at),
                    ],
                )
                .await
                .map_err(ApiError::internal)?;
        }

        let mut affected_prs = vec![pr.number];
        if let Some(rev) = reverts_pr {
            affected_prs.push(rev);
        }
        let mut commit_shas = vec![persisted_head_sha];
        if let Some(msha) = persisted_merge_sha {
            commit_shas.push(msha);
        }
        let mut observation_urls = Vec::new();
        if let Some(url) = persisted_html_url
            && !url.trim().is_empty()
        {
            observation_urls.push(url);
        }
        let scope = WebhookLineageScope {
            affected_pr_numbers: affected_prs,
            branches: vec![persisted_head_branch],
            base_branch: persisted_base_branch,
            commit_shas,
            window_start_ms: Some(persisted_opened_at),
            window_end_ms: Some(persisted_end_at),
            observation_urls,
        };
        let job_id =
            enqueue_webhook_lineage_job(tx, &project.tenant_id, &project.project_id, &scope, now)
                .await?;
        job_ids.push(job_id);
    }
    Ok((projects.len(), job_ids))
}
