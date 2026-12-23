use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use axum::http::StatusCode;
use tokio_postgres::{IsolationLevel, Row};

use crate::crypto::now_ms;
use crate::lineage::{CommitLinkState, ComputedSessionLineage, PrLinkState, apply_dirty_lineage};
use crate::lineage_query::{
    LINEAGE_SESSION_COLS, SessionMetaState, decrypt_session_rows, load_event_chunks_for_ids,
    load_existing_links, load_full_pr_and_commit_rows, load_scoped_pr_and_commit_rows,
    stamp_clean_eval_seq,
};
use crate::lineage_score::{
    DAY_MS, MatchScore, PrRecord, SessionRecord, format_pr_badge, is_generic_branch,
    score_session_pr, sha_matches, strip_branch_ref,
};
use crate::merged_guard::build_commits_and_prs_from_rows;
use crate::state::{ApiError, AppState};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn correlate_lineage_inner(
    state: &Arc<AppState>,
    tenant_id: &str,
    tenant_kms_revoked: bool,
    tenant_key_epoch: i64,
    project_id: &str,
    wrapped_dek: &[u8],
    session_ids: Option<&[String]>,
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

    let (
        sessions,
        existing_meta_by_session,
        eval_state_by_session,
        snap_merged_pr_seq,
        commit_rows,
        pr_rows,
        existing_pr_rows,
        existing_commit_rows,
        scoped_default_branch,
    ) = if let Some(ids) = session_ids {
        let mut sorted_ids = ids.to_vec();
        sorted_ids.sort();
        sorted_ids.dedup();
        let (session_rows, existing_pr_rows, existing_commit_rows, ev_chunks) = {
            let mut db = state.db.get().await.map_err(ApiError::internal)?;
            let tx = db
                .build_transaction()
                .isolation_level(IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()
                .await
                .map_err(ApiError::internal)?;
            let session_rows = tx
                .query(
                    &format!(
                        "SELECT {LINEAGE_SESSION_COLS} FROM sessions
                         WHERE project_id = $1 AND retract_state = 'active' AND session_id = ANY($2::TEXT[])
                         ORDER BY session_id COLLATE \"C\" ASC"
                    ),
                    &[&project_id, &sorted_ids],
                )
                .await
                .map_err(ApiError::internal)?;
            if session_rows.is_empty() {
                tx.commit().await.map_err(ApiError::internal)?;
                return Ok(());
            }
            let target_ids: Vec<String> = session_rows.iter().map(|r| r.get(0)).collect();
            let ev_chunks = load_event_chunks_for_ids(&tx, project_id, &target_ids).await?;
            let (existing_pr_rows, existing_commit_rows) =
                load_existing_links(&tx, project_id, &target_ids).await?;
            tx.commit().await.map_err(ApiError::internal)?;
            (
                session_rows,
                existing_pr_rows,
                existing_commit_rows,
                ev_chunks,
            )
        };
        let eval_state_by_session: HashMap<String, (i64, i64)> = session_rows
            .iter()
            .map(|r| {
                (
                    r.get::<_, String>(0),
                    (r.get::<_, i64>(10), r.get::<_, i64>(11)),
                )
            })
            .collect();
        let (sessions, existing_meta_by_session) =
            decrypt_session_rows(&dek, tenant_id, project_id, session_rows, &ev_chunks);
        let (snap_seq, default_branch, commit_rows, pr_rows) = {
            let db = state.db.get().await.map_err(ApiError::internal)?;
            let snap_seq: i64 = db
                .query_opt(
                    "SELECT merged_pr_seq FROM projects WHERE id = $1",
                    &[&project_id],
                )
                .await
                .map_err(ApiError::internal)?
                .map_or(0, |r| r.get(0));
            let (default_branch, commit_rows, pr_rows) =
                load_scoped_pr_and_commit_rows(&*db, project_id, &sessions, &existing_pr_rows)
                    .await?;
            (snap_seq, default_branch, commit_rows, pr_rows)
        };
        (
            sessions,
            existing_meta_by_session,
            eval_state_by_session,
            snap_seq,
            commit_rows,
            pr_rows,
            existing_pr_rows,
            existing_commit_rows,
            Some(default_branch),
        )
    } else {
        let (
            session_rows,
            commit_rows,
            pr_rows,
            existing_pr_rows,
            existing_commit_rows,
            ev_chunks,
            snap_seq,
        ) = {
            let mut db = state.db.get().await.map_err(ApiError::internal)?;
            let tx = db
                .build_transaction()
                .isolation_level(IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()
                .await
                .map_err(ApiError::internal)?;
            let snap_seq: i64 = tx
                .query_opt(
                    "SELECT merged_pr_seq FROM projects WHERE id = $1",
                    &[&project_id],
                )
                .await
                .map_err(ApiError::internal)?
                .map_or(0, |r| r.get(0));
            let session_rows = tx
                .query(
                    &format!(
                        "SELECT {LINEAGE_SESSION_COLS} FROM sessions
                         WHERE project_id = $1 AND retract_state = 'active'"
                    ),
                    &[&project_id],
                )
                .await
                .map_err(ApiError::internal)?;
            if session_rows.is_empty() {
                tx.commit().await.map_err(ApiError::internal)?;
                return Ok(());
            }
            let target_ids: Vec<String> = session_rows.iter().map(|r| r.get(0)).collect();
            let ev_chunks = load_event_chunks_for_ids(&tx, project_id, &target_ids).await?;
            let (commit_rows, pr_rows) = load_full_pr_and_commit_rows(&tx, project_id).await?;
            let (existing_pr_rows, existing_commit_rows) =
                load_existing_links(&tx, project_id, &target_ids).await?;
            tx.commit().await.map_err(ApiError::internal)?;
            (
                session_rows,
                commit_rows,
                pr_rows,
                existing_pr_rows,
                existing_commit_rows,
                ev_chunks,
                snap_seq,
            )
        };
        let eval_state_by_session: HashMap<String, (i64, i64)> = session_rows
            .iter()
            .map(|r| {
                (
                    r.get::<_, String>(0),
                    (r.get::<_, i64>(10), r.get::<_, i64>(11)),
                )
            })
            .collect();
        let (sessions, existing_meta_by_session) =
            decrypt_session_rows(&dek, tenant_id, project_id, session_rows, &ev_chunks);
        (
            sessions,
            existing_meta_by_session,
            eval_state_by_session,
            snap_seq,
            commit_rows,
            pr_rows,
            existing_pr_rows,
            existing_commit_rows,
            None,
        )
    };

    let now = now_ms();
    let (dirty, merged_sids) = compute_dirty_lineage(
        state,
        project_id,
        now,
        &sessions,
        existing_meta_by_session,
        commit_rows,
        pr_rows,
        existing_pr_rows,
        existing_commit_rows,
        scoped_default_branch,
    );
    let mut dirty_ids: Vec<String> = dirty.into_iter().map(|d| d.session_id).collect();
    dirty_ids.sort();
    dirty_ids.dedup();
    let dirty_set: HashSet<&str> = dirty_ids.iter().map(String::as_str).collect();

    if snap_merged_pr_seq > 0 {
        let mut stamp_sids: Vec<String> = Vec::new();
        let mut stamp_in_seqs: Vec<i64> = Vec::new();
        for s in &sessions {
            if dirty_set.contains(s.session_id.as_str()) || merged_sids.contains(&s.session_id) {
                continue;
            }
            if let Some(&(eval_seq, in_seq)) = eval_state_by_session.get(&s.session_id)
                && eval_seq < snap_merged_pr_seq
            {
                stamp_sids.push(s.session_id.clone());
                stamp_in_seqs.push(in_seq);
            }
        }
        stamp_clean_eval_seq(
            state,
            project_id,
            snap_merged_pr_seq,
            &stamp_sids,
            &stamp_in_seqs,
        )
        .await?;
    }
    if dirty_ids.is_empty() {
        return Ok(());
    }

    let mut owned_db = state.db.get().await.map_err(ApiError::internal)?;
    let tx = owned_db.transaction().await.map_err(ApiError::internal)?;
    let locked_rows = tx
        .query(
            &format!(
                "SELECT {LINEAGE_SESSION_COLS} FROM sessions
                 WHERE project_id = $1 AND retract_state = 'active' AND session_id = ANY($2::TEXT[])
                 ORDER BY session_id COLLATE \"C\" ASC
                 FOR UPDATE"
            ),
            &[&project_id, &dirty_ids],
        )
        .await
        .map_err(ApiError::internal)?;
    if locked_rows.is_empty() {
        tx.commit().await.map_err(ApiError::internal)?;
        return Ok(());
    }
    let tx_merged_pr_seq: i64 = tx
        .query_opt(
            "SELECT merged_pr_seq FROM projects WHERE id = $1",
            &[&project_id],
        )
        .await
        .map_err(ApiError::internal)?
        .map_or(0, |r| r.get(0));
    let locked_ids: Vec<String> = locked_rows.iter().map(|r| r.get(0)).collect();
    let locked_ev_chunks = load_event_chunks_for_ids(&tx, project_id, &locked_ids).await?;
    let (locked_sessions, locked_meta) =
        decrypt_session_rows(&dek, tenant_id, project_id, locked_rows, &locked_ev_chunks);
    let (locked_pr_links, locked_commit_links) =
        load_existing_links(&tx, project_id, &locked_ids).await?;
    let (locked_default_branch, locked_commits, locked_prs) =
        load_scoped_pr_and_commit_rows(&tx, project_id, &locked_sessions, &locked_pr_links).await?;
    let (mut verified_dirty, verified_merged) = compute_dirty_lineage(
        state,
        project_id,
        now_ms(),
        &locked_sessions,
        locked_meta,
        locked_commits,
        locked_prs,
        locked_pr_links,
        locked_commit_links,
        Some(locked_default_branch),
    );
    if !verified_dirty.is_empty() {
        verified_dirty.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        apply_dirty_lineage(&tx, project_id, now_ms(), &verified_dirty).await?;
    }
    if tx_merged_pr_seq > 0 {
        let clean_ids: Vec<String> = locked_sessions
            .iter()
            .filter(|s| !verified_merged.contains(&s.session_id))
            .map(|s| s.session_id.clone())
            .collect();
        if !clean_ids.is_empty() {
            tx.execute(
                "UPDATE sessions
                 SET lineage_eval_seq = $3
                 WHERE project_id = $1
                   AND session_id = ANY($2::TEXT[])
                   AND is_merged_pr = FALSE
                   AND lineage_eval_seq < $3",
                &[&project_id, &clean_ids, &tx_merged_pr_seq],
            )
            .await
            .map_err(ApiError::internal)?;
        }
    }
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compute_dirty_lineage(
    state: &Arc<AppState>,
    project_id: &str,
    now: i64,
    sessions: &[SessionRecord],
    existing_meta_by_session: HashMap<String, SessionMetaState>,
    commit_rows: Vec<Row>,
    pr_rows: Vec<Row>,
    existing_pr_rows: Vec<Row>,
    existing_commit_rows: Vec<Row>,
    scoped_default_branch: Option<String>,
) -> (Vec<ComputedSessionLineage>, HashSet<String>) {
    let mut existing_pr_by_session: HashMap<String, BTreeMap<i64, PrLinkState>> = HashMap::new();
    for row in existing_pr_rows {
        let sid: String = row.get(0);
        let pr_number: i64 = row.get(1);
        existing_pr_by_session.entry(sid).or_default().insert(
            pr_number,
            PrLinkState {
                confidence_tier: row.get(2),
                confidence_score: row.get(3),
                matched_signals: row.get(4),
                matched_files: row.get(5),
            },
        );
    }

    let mut existing_commits_by_session: HashMap<String, BTreeMap<String, CommitLinkState>> =
        HashMap::new();
    for row in existing_commit_rows {
        let sid: String = row.get(0);
        let sha: String = row.get(1);
        existing_commits_by_session.entry(sid).or_default().insert(
            sha,
            CommitLinkState {
                pr_number: row.get(2),
                confidence_tier: row.get(3),
                confidence_score: row.get(4),
            },
        );
    }

    let (all_commits, prs) = build_commits_and_prs_from_rows(commit_rows, pr_rows);

    let default_branch = scoped_default_branch.unwrap_or_else(|| {
        prs.iter()
            .find(|pr| pr.is_default_branch)
            .map(|pr| pr.base_branch.clone())
            .unwrap_or_else(|| "main".to_string())
    });

    let mut dirty = Vec::new();
    let mut merged_sids = HashSet::new();
    for session in sessions {
        let mut pr_links: BTreeMap<i64, PrLinkState> = BTreeMap::new();
        let mut commit_links: BTreeMap<String, CommitLinkState> = BTreeMap::new();
        let mut best: Option<(&PrRecord, MatchScore)> = None;
        let mut has_merged_default_pr = false;
        for pr in &prs {
            let Some(m) = score_session_pr(session, pr) else {
                continue;
            };
            if pr.state == "merged" && pr.is_default_branch {
                has_merged_default_pr = true;
            }
            pr_links.insert(
                pr.pr_number,
                PrLinkState {
                    confidence_tier: m.tier.as_str().to_string(),
                    confidence_score: m.score,
                    matched_signals: m.signals.clone(),
                    matched_files: m.matched_files.clone(),
                },
            );

            let mut commit_targets = BTreeSet::new();
            if !pr.head_sha.is_empty() {
                commit_targets.insert(pr.head_sha.to_ascii_lowercase());
            }
            if let Some(merge_sha) = &pr.merge_commit_sha
                && !merge_sha.is_empty()
            {
                commit_targets.insert(merge_sha.to_ascii_lowercase());
            }
            for sha in &pr.commit_shas {
                commit_targets.insert(sha.to_ascii_lowercase());
            }
            for sha in commit_targets {
                let next_tier = m.tier.as_str().to_string();
                commit_links
                    .entry(sha)
                    .and_modify(|cur| {
                        cur.pr_number = Some(pr.pr_number).or(cur.pr_number);
                        if m.score >= cur.confidence_score {
                            cur.confidence_tier = next_tier.clone();
                        }
                        cur.confidence_score = cur.confidence_score.max(m.score);
                    })
                    .or_insert(CommitLinkState {
                        pr_number: Some(pr.pr_number),
                        confidence_tier: next_tier,
                        confidence_score: m.score,
                    });
            }

            let replace = match &best {
                None => true,
                Some((cur_pr, cur_m)) => {
                    pr_rank(&pr.state) > pr_rank(&cur_pr.state)
                        || (pr_rank(&pr.state) == pr_rank(&cur_pr.state)
                            && (m.score > cur_m.score
                                || (m.score == cur_m.score && pr.pr_number > cur_pr.pr_number)))
                }
            };
            if replace {
                best = Some((pr, m));
            }
        }

        if let Some(hc) = &session.head_commit
            && let Some(sb) = session.git_branch.as_deref()
            && !is_generic_branch(sb, &default_branch)
        {
            let norm_sb = strip_branch_ref(sb);
            for commit in &all_commits {
                let commit_non_generic = commit
                    .branch
                    .as_deref()
                    .is_none_or(|cb| !is_generic_branch(cb, &default_branch));
                let branch_or_files_match = commit
                    .branch
                    .as_deref()
                    .is_none_or(|cb| strip_branch_ref(cb) == norm_sb)
                    || !session.touched_files.is_disjoint(&commit.files);
                if commit_non_generic && branch_or_files_match && sha_matches(hc, &commit.sha) {
                    commit_links
                        .entry(commit.sha.to_ascii_lowercase())
                        .or_insert(CommitLinkState {
                            pr_number: commit.pr_num,
                            confidence_tier: "exact_sha".to_string(),
                            confidence_score: 98,
                        });
                }
            }
        }

        let (badge, merged_default) = match best {
            Some((pr, _)) => (
                Some(format_pr_badge(
                    pr.pr_number,
                    &pr.state,
                    &pr.head_branch,
                    pr.superseded_by_pr,
                )),
                has_merged_default_pr,
            ),
            None => {
                let stale = session
                    .git_branch
                    .as_deref()
                    .is_some_and(|b| !is_generic_branch(b, &default_branch))
                    && now.saturating_sub(session.updated_at_ms) > 7 * DAY_MS;
                if stale {
                    (Some("Uncommitted / Abandoned".to_string()), false)
                } else {
                    (None, false)
                }
            }
        };
        if merged_default {
            merged_sids.insert(session.session_id.clone());
        }
        let web_url = state.session_web_url(project_id, &session.session_id);
        let empty_prs = BTreeMap::new();
        let empty_commits = BTreeMap::new();
        let old_prs = existing_pr_by_session
            .get(&session.session_id)
            .unwrap_or(&empty_prs);
        let old_commits = existing_commits_by_session
            .get(&session.session_id)
            .unwrap_or(&empty_commits);
        let next_meta = SessionMetaState {
            outcome_badge: badge.clone(),
            is_merged_pr: merged_default,
            web_url: Some(web_url.clone()),
        };
        let links_changed = *old_prs != pr_links;
        let commits_changed = *old_commits != commit_links;
        let meta_changed = existing_meta_by_session.get(&session.session_id) != Some(&next_meta);
        if links_changed || commits_changed || meta_changed {
            dirty.push(ComputedSessionLineage {
                session_id: session.session_id.clone(),
                pr_links,
                commit_links,
                badge,
                merged_default,
                web_url,
                links_changed,
                commits_changed,
                meta_changed,
            });
        }
    }

    (dirty, merged_sids)
}

fn pr_rank(state: &str) -> u8 {
    match state {
        "merged" => 3,
        "open" => 2,
        _ => 1,
    }
}
