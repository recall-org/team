use std::collections::{BTreeMap, BTreeSet};

use team_proto::api::IngestEventPayload;
use team_proto::tokenizer::normalize_file_path;
use tokio_postgres::{Row, Transaction};

use crate::crypto::{decrypt_blob, session_aad};
use crate::ingest::{EncryptedHeader, collect_event_paths};
use crate::lineage_query::{CommitEntry, load_scoped_pr_and_commit_rows_db};
use crate::lineage_score::{
    DAY_MS, HOUR_MS, PrRecord, SessionRecord, is_generic_branch, score_session_pr, sha_matches,
    to_epoch_ms,
};
use crate::session_chunks::{
    decrypt_assembled_items, decrypt_verified_events, load_chunks_for_single,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MergedGuardVerdict {
    NotMerged,
    ConfirmedMerged,
    Unverified,
}

type BranchCommitRow = (String, Vec<String>, Option<i64>, i64);

pub(crate) fn build_commits_and_prs_from_rows(
    commit_rows: Vec<Row>,
    pr_rows: Vec<Row>,
) -> (Vec<CommitEntry>, Vec<PrRecord>) {
    let mut commits_by_branch: BTreeMap<String, Vec<BranchCommitRow>> = BTreeMap::new();
    let mut commits_by_pr: BTreeMap<i64, Vec<(String, Vec<String>)>> = BTreeMap::new();
    let mut all_commits: Vec<CommitEntry> = Vec::with_capacity(commit_rows.len());
    for row in commit_rows {
        let sha: String = row.get(0);
        let branch: Option<String> = row.get(1);
        let pr_num: Option<i64> = row.get(2);
        let files: Vec<String> = row.get(3);
        let committed_at_ms: i64 = row.get(4);
        let norm_files: BTreeSet<String> = files
            .iter()
            .map(|f| normalize_file_path(f))
            .filter(|f| !f.is_empty())
            .collect();
        all_commits.push(CommitEntry {
            sha: sha.clone(),
            branch: branch.clone(),
            pr_num,
            files: norm_files,
        });
        if let Some(b) = branch {
            commits_by_branch.entry(b).or_default().push((
                sha.clone(),
                files.clone(),
                pr_num,
                committed_at_ms,
            ));
        }
        if let Some(n) = pr_num {
            commits_by_pr.entry(n).or_default().push((sha, files));
        }
    }

    let mut prs = Vec::with_capacity(pr_rows.len());
    for row in pr_rows {
        let pr_number: i64 = row.get(0);
        let state: String = row.get(1);
        let head_branch: String = row.get(2);
        let base_branch: String = row.get(3);
        let head_sha: String = row.get(4);
        let merge_commit_sha: Option<String> = row.get(5);
        let raw_files: Vec<String> = row.get(8);
        let opened_at_ms: i64 = row.get(10);
        let updated_at_ms: i64 = row.get(11);
        let merged_at_ms: Option<i64> = row.get(12);
        let pr_end = merged_at_ms.unwrap_or(updated_at_ms);
        let mut touched_files: BTreeSet<String> = raw_files
            .into_iter()
            .map(|f| normalize_file_path(&f))
            .filter(|f| !f.is_empty())
            .collect();
        let mut commit_shas = Vec::new();
        let include_commit_sha = |sha: &str| {
            merge_commit_sha
                .as_deref()
                .is_none_or(|m| !sha_matches(sha, m) || sha_matches(sha, &head_sha))
        };
        if let Some(list) = commits_by_pr.get(&pr_number) {
            for (sha, files) in list {
                if include_commit_sha(sha) {
                    commit_shas.push(sha.clone());
                }
                for f in files {
                    let norm = normalize_file_path(f);
                    if !norm.is_empty() {
                        touched_files.insert(norm);
                    }
                }
            }
        }
        if !is_generic_branch(&head_branch, &base_branch)
            && let Some(list) = commits_by_branch.get(&head_branch)
        {
            for (sha, files, c_pr_num, c_ts) in list {
                if c_pr_num.is_some_and(|n| n != pr_number) {
                    continue;
                }
                let in_pr_window = *c_ts >= opened_at_ms.saturating_sub(14 * DAY_MS)
                    && (state == "open" || *c_ts <= pr_end.saturating_add(2 * HOUR_MS));
                if !sha_matches(sha, &head_sha) && !in_pr_window {
                    continue;
                }
                if include_commit_sha(sha) {
                    commit_shas.push(sha.clone());
                }
                for f in files {
                    let norm = normalize_file_path(f);
                    if !norm.is_empty() {
                        touched_files.insert(norm);
                    }
                }
            }
        }
        commit_shas.sort();
        commit_shas.dedup();
        prs.push(PrRecord {
            pr_number,
            state,
            head_branch,
            base_branch,
            head_sha,
            merge_commit_sha,
            is_default_branch: row.get(6),
            superseded_by_pr: row.get(7),
            touched_files,
            commit_shas,
            html_url: row.get(9),
            opened_at_ms,
            updated_at_ms,
            merged_at_ms,
        });
    }
    (all_commits, prs)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_merged_guard_in_tx(
    tx: &Transaction<'_>,
    tenant_id: &str,
    project_id: &str,
    session_id: &str,
    row_is_merged_pr: bool,
    dek: Option<&[u8; 32]>,
    stamp_if_clean: bool,
) -> Result<MergedGuardVerdict, tokio_postgres::Error> {
    if row_is_merged_pr {
        return Ok(MergedGuardVerdict::ConfirmedMerged);
    }
    let seq_row = tx
        .query_one(
            "SELECT
                COALESCE((SELECT merged_pr_seq FROM projects WHERE id = $1), 0),
                COALESCE((SELECT lineage_eval_seq FROM sessions WHERE project_id = $1 AND session_id = $2), 0)",
            &[&project_id, &session_id],
        )
        .await?;
    let proj_merged_pr_seq: i64 = seq_row.get(0);
    let sess_eval_seq: i64 = seq_row.get(1);
    if proj_merged_pr_seq == 0 || sess_eval_seq >= proj_merged_pr_seq {
        return Ok(MergedGuardVerdict::NotMerged);
    }
    let fast = tx
        .query_one(
            "SELECT
                EXISTS (
                    SELECT 1 FROM session_lineage_links l
                    JOIN project_pull_requests pr
                      ON pr.project_id = l.project_id AND pr.pr_number = l.pr_number
                    WHERE l.project_id = $1 AND l.session_id = $2
                      AND pr.state = 'merged' AND pr.is_default_branch = TRUE
                ),
                EXISTS (
                    SELECT 1 FROM project_pull_requests
                    WHERE project_id = $1 AND state = 'merged' AND is_default_branch = TRUE
                )",
            &[&project_id, &session_id],
        )
        .await?;
    if fast.get::<_, bool>(0) {
        return Ok(MergedGuardVerdict::ConfirmedMerged);
    }
    if !fast.get::<_, bool>(1) {
        return Ok(MergedGuardVerdict::NotMerged);
    }
    let Some(dek) = dek else {
        return Ok(MergedGuardVerdict::Unverified);
    };
    let Some(srow) = tx
        .query_opt(
            "SELECT started_at, updated_at, git_branch, head_commit, encrypted_events, encrypted_header
             FROM sessions
             WHERE project_id = $1 AND session_id = $2",
            &[&project_id, &session_id],
        )
        .await?
    else {
        return Ok(MergedGuardVerdict::NotMerged);
    };
    let started_at: i64 = srow.get(0);
    let updated_at: Option<i64> = srow.get(1);
    let git_branch: Option<String> = srow.get(2);
    let head_commit: Option<String> = srow.get(3);
    let enc_events: Vec<u8> = srow.get(4);
    let enc_header: Vec<u8> = srow.get(5);
    let ev_chunks = load_chunks_for_single(tx, project_id, session_id, "events").await?;
    let ev_seq_ok = ev_chunks
        .iter()
        .enumerate()
        .all(|(i, (seq, _))| *seq == (i as i32) + 1);
    let opt_hdr = decrypt_blob(
        dek,
        &session_aad(tenant_id, project_id, session_id, "header"),
        &enc_header,
    )
    .ok()
    .and_then(|b| serde_json::from_slice::<EncryptedHeader>(&b).ok());

    let (events, events_verified_complete) = match opt_hdr.as_ref() {
        Some(hdr) if hdr.event_count.is_some() && hdr.ev_chain.is_some() => {
            match decrypt_verified_events(
                dek,
                tenant_id,
                project_id,
                session_id,
                hdr,
                &enc_events,
                &ev_chunks,
            ) {
                Ok((evs, _)) => (evs, true),
                Err(_) if ev_seq_ok => (
                    decrypt_assembled_items::<IngestEventPayload>(
                        dek,
                        tenant_id,
                        project_id,
                        session_id,
                        "events",
                        &enc_events,
                        &ev_chunks,
                        None,
                    )
                    .ok()
                    .map(|(v, _)| v)
                    .unwrap_or_default(),
                    false,
                ),
                Err(_) => (Vec::new(), false),
            }
        }
        Some(hdr) if hdr.ev_chunk_count == 0 && ev_chunks.is_empty() => {
            match decrypt_assembled_items::<IngestEventPayload>(
                dek,
                tenant_id,
                project_id,
                session_id,
                "events",
                &enc_events,
                &ev_chunks,
                Some(0),
            ) {
                Ok((evs, _)) => (evs, true),
                Err(_) => (Vec::new(), false),
            }
        }
        _ if ev_seq_ok => (
            decrypt_assembled_items::<IngestEventPayload>(
                dek,
                tenant_id,
                project_id,
                session_id,
                "events",
                &enc_events,
                &ev_chunks,
                None,
            )
            .ok()
            .map(|(v, _)| v)
            .unwrap_or_default(),
            false,
        ),
        _ => (Vec::new(), false),
    };

    let touched_files: BTreeSet<String> = collect_event_paths(&events)
        .into_iter()
        .map(|p| normalize_file_path(&p))
        .filter(|p| !p.is_empty())
        .collect();
    let raw_targets: Vec<String> = events.iter().filter_map(|e| e.target.clone()).collect();
    let session_rec = SessionRecord {
        session_id: session_id.to_string(),
        started_at_ms: to_epoch_ms(started_at),
        updated_at_ms: to_epoch_ms(updated_at.unwrap_or(started_at)),
        git_branch,
        head_commit,
        touched_files,
        raw_targets,
    };

    let (_, commit_rows, pr_rows) =
        load_scoped_pr_and_commit_rows_db(tx, project_id, std::slice::from_ref(&session_rec), &[])
            .await?;
    let (_, prs) = build_commits_and_prs_from_rows(commit_rows, pr_rows);
    let matches_merged = prs.iter().any(|pr| {
        pr.state == "merged" && pr.is_default_branch && score_session_pr(&session_rec, pr).is_some()
    });
    if matches_merged {
        return Ok(MergedGuardVerdict::ConfirmedMerged);
    }
    if !events_verified_complete {
        return Ok(MergedGuardVerdict::Unverified);
    }
    if stamp_if_clean && proj_merged_pr_seq > 0 {
        tx.execute(
            "UPDATE sessions
             SET lineage_eval_seq = $3
             WHERE project_id = $1 AND session_id = $2
               AND is_merged_pr = FALSE
               AND lineage_eval_seq < $3",
            &[&project_id, &session_id, &proj_merged_pr_seq],
        )
        .await?;
    }
    Ok(MergedGuardVerdict::NotMerged)
}
