use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use team_proto::tokenizer::{extract_observation_tokens, normalize_file_path};
use tokio_postgres::{GenericClient, Row};

use crate::crypto::{decrypt_blob, session_aad};
use crate::ingest::{EncryptedHeader, collect_event_paths};
use crate::lineage_score::{
    DAY_MS, HOUR_MS, SessionRecord, is_generic_branch, strip_branch_ref, to_epoch_ms,
};
use crate::lineage_sync::correlate_lineage_inner;
use crate::session_chunks::{ChunkMap, decrypt_verified_events, load_chunks_for_pairs};
use crate::state::{ApiError, AppState};

const LINKED_PAGE_SIZE: i64 = 500;
pub(crate) const LINEAGE_SESSION_COLS: &str = "session_id, started_at, updated_at, git_branch, head_commit, encrypted_events, outcome_badge, is_merged_pr, web_url, encrypted_header, lineage_eval_seq, lineage_input_seq";

#[allow(clippy::too_many_arguments)]
pub(crate) async fn correlate_webhook_linked_page(
    state: &Arc<AppState>,
    tenant_id: &str,
    tenant_kms_revoked: bool,
    tenant_key_epoch: i64,
    project_id: &str,
    wrapped_dek: &[u8],
    affected_pr_numbers: &[i64],
    after_sid: Option<&str>,
) -> Result<Option<String>, ApiError> {
    if affected_pr_numbers.is_empty() {
        return Ok(None);
    }
    let batch: Vec<String> = {
        let db = state.db.get().await.map_err(ApiError::internal)?;
        db.query(
            "SELECT s.session_id
             FROM (
                 SELECT DISTINCT session_id
                 FROM session_lineage_links
                 WHERE project_id = $1 AND pr_number = ANY($2::BIGINT[])
             ) s
             WHERE ($3::TEXT IS NULL OR s.session_id COLLATE \"C\" > $3 COLLATE \"C\")
             ORDER BY s.session_id COLLATE \"C\" ASC
             LIMIT $4",
            &[
                &project_id,
                &affected_pr_numbers,
                &after_sid,
                &LINKED_PAGE_SIZE,
            ],
        )
        .await
        .map_err(ApiError::internal)?
        .into_iter()
        .map(|r| r.get::<_, String>(0))
        .collect()
    };
    if batch.is_empty() {
        return Ok(None);
    }
    let has_more = batch.len() >= LINKED_PAGE_SIZE as usize;
    let next_cursor = if has_more {
        batch.last().cloned()
    } else {
        None
    };
    correlate_lineage_inner(
        state,
        tenant_id,
        tenant_kms_revoked,
        tenant_key_epoch,
        project_id,
        wrapped_dek,
        Some(&batch),
    )
    .await?;
    Ok(next_cursor)
}

pub(crate) struct CommitEntry {
    pub(crate) sha: String,
    pub(crate) branch: Option<String>,
    pub(crate) pr_num: Option<i64>,
    pub(crate) files: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionMetaState {
    pub(crate) outcome_badge: Option<String>,
    pub(crate) is_merged_pr: bool,
    pub(crate) web_url: Option<String>,
}

pub(crate) fn decrypt_session_rows(
    dek: &[u8; 32],
    tenant_id: &str,
    project_id: &str,
    session_rows: Vec<Row>,
    ev_chunks: &ChunkMap,
) -> (Vec<SessionRecord>, HashMap<String, SessionMetaState>) {
    let mut sessions = Vec::with_capacity(session_rows.len());
    let mut existing_meta_by_session: HashMap<String, SessionMetaState> =
        HashMap::with_capacity(session_rows.len());
    for row in session_rows {
        let session_id: String = row.get(0);
        let started_at: i64 = row.get(1);
        let updated_at: Option<i64> = row.get(2);
        let enc_events: Vec<u8> = row.get(5);
        let enc_header: Vec<u8> = row.get(9);
        let Ok(header_bytes) = decrypt_blob(
            dek,
            &session_aad(tenant_id, project_id, &session_id, "header"),
            &enc_header,
        ) else {
            tracing::warn!(session_id = %session_id, project_id = %project_id, "lineage skipping unreadable header");
            continue;
        };
        let Ok(header) = serde_json::from_slice::<EncryptedHeader>(&header_bytes) else {
            tracing::warn!(session_id = %session_id, project_id = %project_id, "lineage skipping corrupt header");
            continue;
        };
        let chunk_slice = ev_chunks
            .get(&(
                project_id.to_string(),
                session_id.clone(),
                "events".to_string(),
            ))
            .map_or(&[][..], Vec::as_slice);
        let Ok((events, _)) = decrypt_verified_events(
            dek,
            tenant_id,
            project_id,
            &session_id,
            &header,
            &enc_events,
            chunk_slice,
        ) else {
            tracing::warn!(session_id = %session_id, project_id = %project_id, "lineage skipping unreadable events");
            continue;
        };
        existing_meta_by_session.insert(
            session_id.clone(),
            SessionMetaState {
                outcome_badge: row.get(6),
                is_merged_pr: row.get(7),
                web_url: row.get(8),
            },
        );
        let touched_files: BTreeSet<String> = collect_event_paths(&events)
            .into_iter()
            .map(|p| normalize_file_path(&p))
            .filter(|p| !p.is_empty())
            .collect();
        let raw_targets: Vec<String> = events.iter().filter_map(|e| e.target.clone()).collect();
        let started_at_ms = to_epoch_ms(started_at);
        let updated_at_ms = to_epoch_ms(updated_at.unwrap_or(started_at));
        sessions.push(SessionRecord {
            session_id,
            started_at_ms,
            updated_at_ms,
            git_branch: row.get(3),
            head_commit: row.get(4),
            touched_files,
            raw_targets,
        });
    }
    (sessions, existing_meta_by_session)
}

const PR_SELECT_COLUMNS: &str = "pr_number, state, head_branch, base_branch, head_sha, merge_commit_sha, is_default_branch, superseded_by_pr, touched_files, html_url, opened_at_ms, updated_at_ms, merged_at_ms";
const COMMIT_SELECT_COLUMNS: &str = "commit_sha, branch, pr_number, touched_files, committed_at_ms";

pub(crate) async fn load_event_chunks_for_ids<C: GenericClient>(
    client: &C,
    project_id: &str,
    ids: &[String],
) -> Result<ChunkMap, ApiError> {
    let pairs: Vec<(String, String)> = ids
        .iter()
        .map(|sid| (project_id.to_string(), sid.clone()))
        .collect();
    load_chunks_for_pairs(client, &pairs, &["events"])
        .await
        .map_err(ApiError::internal)
}

pub(crate) async fn load_existing_links<C: GenericClient>(
    client: &C,
    project_id: &str,
    target_ids: &[String],
) -> Result<(Vec<Row>, Vec<Row>), ApiError> {
    let existing_pr_rows = client
        .query(
            "SELECT session_id, pr_number, confidence_tier, confidence_score,
                    matched_signals, matched_files
             FROM session_lineage_links
             WHERE project_id = $1 AND session_id = ANY($2::TEXT[])",
            &[&project_id, &target_ids],
        )
        .await
        .map_err(ApiError::internal)?;
    let existing_commit_rows = client
        .query(
            "SELECT session_id, commit_sha, pr_number, confidence_tier, confidence_score
             FROM session_commit_links
             WHERE project_id = $1 AND session_id = ANY($2::TEXT[])",
            &[&project_id, &target_ids],
        )
        .await
        .map_err(ApiError::internal)?;
    Ok((existing_pr_rows, existing_commit_rows))
}

pub(crate) async fn load_full_pr_and_commit_rows<C: GenericClient>(
    client: &C,
    project_id: &str,
) -> Result<(Vec<Row>, Vec<Row>), ApiError> {
    let commit_sql =
        format!("SELECT {COMMIT_SELECT_COLUMNS} FROM project_commits WHERE project_id = $1");
    let commit_rows = client
        .query(&commit_sql, &[&project_id])
        .await
        .map_err(ApiError::internal)?;
    let pr_sql =
        format!("SELECT {PR_SELECT_COLUMNS} FROM project_pull_requests WHERE project_id = $1");
    let pr_rows = client
        .query(&pr_sql, &[&project_id])
        .await
        .map_err(ApiError::internal)?;
    Ok((commit_rows, pr_rows))
}

pub(crate) async fn load_scoped_pr_and_commit_rows<C: GenericClient>(
    client: &C,
    project_id: &str,
    sessions: &[SessionRecord],
    existing_pr_rows: &[Row],
) -> Result<(String, Vec<Row>, Vec<Row>), ApiError> {
    load_scoped_pr_and_commit_rows_db(client, project_id, sessions, existing_pr_rows)
        .await
        .map_err(ApiError::internal)
}

pub(crate) async fn load_scoped_pr_and_commit_rows_db<C: GenericClient>(
    client: &C,
    project_id: &str,
    sessions: &[SessionRecord],
    existing_pr_rows: &[Row],
) -> Result<(String, Vec<Row>, Vec<Row>), tokio_postgres::Error> {
    let default_branch = client
        .query_opt(
            "SELECT base_branch
             FROM project_pull_requests
             WHERE project_id = $1 AND is_default_branch = TRUE
             LIMIT 1",
            &[&project_id],
        )
        .await?
        .map(|r| r.get::<_, String>(0))
        .unwrap_or_else(|| "main".to_string());

    let mut raw_intervals: Vec<(i64, i64)> = sessions
        .iter()
        .map(|s| {
            (
                s.started_at_ms.saturating_sub(2 * HOUR_MS),
                s.updated_at_ms.saturating_add(14 * DAY_MS),
            )
        })
        .collect();
    raw_intervals.sort_unstable_by_key(|&(start, end)| (start, end));
    let mut win_starts: Vec<i64> = Vec::new();
    let mut win_ends: Vec<i64> = Vec::new();
    for (start, end) in raw_intervals {
        if let Some(last_end) = win_ends.last_mut()
            && start <= *last_end
        {
            if end > *last_end {
                *last_end = end;
            }
        } else {
            win_starts.push(start);
            win_ends.push(end);
        }
    }

    let mut branch_variants: BTreeSet<String> = BTreeSet::new();
    let mut pr_sha7s: BTreeSet<String> = BTreeSet::new();
    let mut session_head_sha7s: BTreeSet<String> = BTreeSet::new();
    let mut pr_numbers: BTreeSet<i64> = BTreeSet::new();
    let mut obs_urls: BTreeSet<String> = BTreeSet::new();

    for row in existing_pr_rows {
        pr_numbers.insert(row.get::<_, i64>(1));
    }

    for session in sessions {
        if let Some(raw_branch) = session.git_branch.as_deref()
            && !is_generic_branch(raw_branch, "")
        {
            let clean = strip_branch_ref(raw_branch);
            if !clean.is_empty() {
                branch_variants.insert(clean.to_string());
                branch_variants.insert(format!("refs/heads/{clean}"));
                branch_variants.insert(format!("origin/{clean}"));
            }
        }
        if let Some(hc) = session.head_commit.as_deref() {
            let lower = hc.trim().to_ascii_lowercase();
            if lower.len() >= 7 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                let s7 = lower[..7].to_string();
                pr_sha7s.insert(s7.clone());
                if session
                    .git_branch
                    .as_deref()
                    .is_some_and(|b| !is_generic_branch(b, &default_branch))
                {
                    session_head_sha7s.insert(s7);
                }
            }
        }
        for target in &session.raw_targets {
            for tok in extract_observation_tokens(target) {
                if let Some(rest) = tok.strip_prefix("obs:pull:") {
                    if let Ok(n) = rest.parse::<i64>() {
                        pr_numbers.insert(n);
                    }
                } else if let Some(s7) = tok.strip_prefix("obs:sha7:") {
                    pr_sha7s.insert(s7.to_string());
                } else if let Some(url) = tok.strip_prefix("obs:url:") {
                    let trimmed = url.trim_end_matches('/');
                    if !trimmed.is_empty() {
                        obs_urls.insert(trimmed.to_string());
                    }
                }
            }
        }
    }

    let mut pr_map: BTreeMap<i64, Row> = BTreeMap::new();
    if !win_starts.is_empty() {
        let window_sql = format!(
            "SELECT DISTINCT ON (pr.pr_number) {PR_SELECT_COLUMNS}
             FROM UNNEST($2::BIGINT[], $3::BIGINT[]) AS w(min_end_ms, max_open_ms)
             JOIN project_pull_requests pr
               ON pr.project_id = $1
              AND COALESCE(pr.merged_at_ms, pr.updated_at_ms) >= w.min_end_ms
              AND pr.opened_at_ms <= w.max_open_ms
             ORDER BY pr.pr_number"
        );
        for row in client
            .query(&window_sql, &[&project_id, &win_starts, &win_ends])
            .await?
        {
            pr_map.entry(row.get::<_, i64>(0)).or_insert(row);
        }
    }

    if !branch_variants.is_empty() {
        let branches: Vec<String> = branch_variants.into_iter().collect();
        let sql = format!(
            "SELECT {PR_SELECT_COLUMNS}
             FROM project_pull_requests
             WHERE project_id = $1 AND head_branch = ANY($2::TEXT[])"
        );
        for row in client.query(&sql, &[&project_id, &branches]).await? {
            pr_map.entry(row.get::<_, i64>(0)).or_insert(row);
        }
    }

    if !pr_sha7s.is_empty() {
        let sha7s: Vec<String> = pr_sha7s.into_iter().collect();
        let head_sql = format!(
            "SELECT {PR_SELECT_COLUMNS}
             FROM project_pull_requests
             WHERE project_id = $1 AND LOWER(LEFT(head_sha, 7)) = ANY($2::TEXT[])"
        );
        for row in client.query(&head_sql, &[&project_id, &sha7s]).await? {
            pr_map.entry(row.get::<_, i64>(0)).or_insert(row);
        }
        let merge_sql = format!(
            "SELECT {PR_SELECT_COLUMNS}
             FROM project_pull_requests
             WHERE project_id = $1
               AND merge_commit_sha IS NOT NULL
               AND LOWER(LEFT(merge_commit_sha, 7)) = ANY($2::TEXT[])"
        );
        for row in client.query(&merge_sql, &[&project_id, &sha7s]).await? {
            pr_map.entry(row.get::<_, i64>(0)).or_insert(row);
        }
    }

    if !pr_numbers.is_empty() {
        let nums: Vec<i64> = pr_numbers.into_iter().collect();
        let sql = format!(
            "SELECT {PR_SELECT_COLUMNS}
             FROM project_pull_requests
             WHERE project_id = $1 AND pr_number = ANY($2::BIGINT[])"
        );
        for row in client.query(&sql, &[&project_id, &nums]).await? {
            pr_map.entry(row.get::<_, i64>(0)).or_insert(row);
        }
    }

    if !obs_urls.is_empty() {
        let urls: Vec<String> = obs_urls.into_iter().collect();
        let sql = format!(
            "SELECT {PR_SELECT_COLUMNS}
             FROM project_pull_requests
             WHERE project_id = $1
               AND html_url IS NOT NULL
               AND RTRIM(html_url, '/') = ANY($2::TEXT[])"
        );
        for row in client.query(&sql, &[&project_id, &urls]).await? {
            pr_map.entry(row.get::<_, i64>(0)).or_insert(row);
        }
    }

    let candidate_pr_numbers: Vec<i64> = pr_map.keys().copied().collect();
    let mut candidate_pr_branches: BTreeSet<String> = BTreeSet::new();
    for row in pr_map.values() {
        let head_branch: String = row.get(2);
        let base_branch: String = row.get(3);
        if !is_generic_branch(&head_branch, &base_branch) {
            candidate_pr_branches.insert(head_branch);
        }
    }

    let mut commit_map: BTreeMap<String, Row> = BTreeMap::new();
    if !candidate_pr_numbers.is_empty() {
        let sql = format!(
            "SELECT {COMMIT_SELECT_COLUMNS}
             FROM project_commits
             WHERE project_id = $1 AND pr_number = ANY($2::BIGINT[])"
        );
        for row in client
            .query(&sql, &[&project_id, &candidate_pr_numbers])
            .await?
        {
            commit_map.entry(row.get::<_, String>(0)).or_insert(row);
        }
    }
    if !candidate_pr_branches.is_empty() {
        let branches: Vec<String> = candidate_pr_branches.into_iter().collect();
        let sql = format!(
            "SELECT {COMMIT_SELECT_COLUMNS}
             FROM project_commits
             WHERE project_id = $1 AND branch = ANY($2::TEXT[])"
        );
        for row in client.query(&sql, &[&project_id, &branches]).await? {
            commit_map.entry(row.get::<_, String>(0)).or_insert(row);
        }
    }
    if !session_head_sha7s.is_empty() {
        let sha7s: Vec<String> = session_head_sha7s.into_iter().collect();
        let sql = format!(
            "SELECT {COMMIT_SELECT_COLUMNS}
             FROM project_commits
             WHERE project_id = $1 AND LOWER(LEFT(commit_sha, 7)) = ANY($2::TEXT[])"
        );
        for row in client.query(&sql, &[&project_id, &sha7s]).await? {
            commit_map.entry(row.get::<_, String>(0)).or_insert(row);
        }
    }

    Ok((
        default_branch,
        commit_map.into_values().collect(),
        pr_map.into_values().collect(),
    ))
}

pub(crate) async fn stamp_clean_eval_seq(
    state: &Arc<AppState>,
    project_id: &str,
    snap_seq: i64,
    stamp_sids: &[String],
    stamp_in_seqs: &[i64],
) -> Result<(), ApiError> {
    if snap_seq <= 0 || stamp_sids.is_empty() {
        return Ok(());
    }
    let db = state.db.get().await.map_err(ApiError::internal)?;
    db.execute(
        "WITH candidates AS (
             SELECT s.project_id, s.session_id
             FROM sessions s
             JOIN UNNEST($3::TEXT[], $4::BIGINT[]) AS v(sid, in_seq)
               ON s.session_id = v.sid AND s.lineage_input_seq = v.in_seq
             WHERE s.project_id = $1
               AND s.retract_state = 'active'
               AND s.is_merged_pr = FALSE
               AND s.lineage_eval_seq < $2
             ORDER BY s.session_id COLLATE \"C\" ASC
             FOR UPDATE OF s SKIP LOCKED
         )
         UPDATE sessions s
         SET lineage_eval_seq = $2
         FROM candidates c
         WHERE s.project_id = c.project_id
           AND s.session_id = c.session_id
           AND s.retract_state = 'active'
           AND s.is_merged_pr = FALSE
           AND s.lineage_eval_seq < $2",
        &[&project_id, &snap_seq, &stamp_sids, &stamp_in_seqs],
    )
    .await
    .map_err(ApiError::internal)?;
    Ok(())
}
