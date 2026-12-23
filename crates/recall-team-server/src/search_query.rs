use std::cmp::Reverse;
use std::collections::HashMap;

use crate::state::{ApiError, AppState};

pub const HOT_WINDOW_DAYS: i64 = 90;
pub const MULTI_PROJECT_CHUNK: usize = 200;
pub const MAX_SCANNED_CANDIDATES: usize = 5_000;
pub const MAX_SCANNED_PER_PROJECT_MULTI: usize = 500;

#[derive(Debug, Clone)]
pub struct CandidateSession {
    pub project_idx: usize,
    pub project_id: String,
    pub session_id: String,
    pub sort_ts_ms: i64,
}

#[derive(Debug, Clone)]
pub struct KeysetCursor {
    pub sort_ts_ms: i64,
    pub session_id: String,
    pub project_id: String,
}

#[derive(Clone)]
pub struct ProjectQueryHashes<'a> {
    pub project_idx: usize,
    pub project_id: &'a str,
    pub blind_hashes: Vec<i64>,
}

pub struct CandidateQueryOptions<'a> {
    pub source_filter_lower: Option<&'a str>,
    pub session_filter: Option<&'a str>,
    pub min_ts: Option<i64>,
    pub max_ts: Option<i64>,
    pub page_limit: i64,
    pub after: Option<&'a KeysetCursor>,
}

type ScanKey = (Reverse<i64>, String, String);

pub struct ProjectScanTracker {
    per_project_cap: usize,
    total_scanned: usize,
    scanned_by_project: Vec<usize>,
    project_capped_phase: Vec<Option<usize>>,
    last_key_by_project: Vec<Option<ScanKey>>,
    earliest_capped_cursor: [Option<KeysetCursor>; 2],
    phase: usize,
    reclaimed: bool,
}

impl ProjectScanTracker {
    pub fn new(total_projects: usize, active_project_count: usize) -> Self {
        let per_project_cap = if active_project_count <= 1 {
            MAX_SCANNED_CANDIDATES
        } else {
            MAX_SCANNED_PER_PROJECT_MULTI
        };
        Self {
            per_project_cap,
            total_scanned: 0,
            scanned_by_project: vec![0; total_projects],
            project_capped_phase: vec![None; total_projects],
            last_key_by_project: vec![None; total_projects],
            earliest_capped_cursor: [None, None],
            phase: 0,
            reclaimed: false,
        }
    }

    pub fn set_phase(&mut self, phase: usize) {
        self.phase = phase.min(1);
    }

    pub fn exhausted_global(&self) -> bool {
        self.total_scanned >= MAX_SCANNED_CANDIDATES
    }

    pub fn is_project_active(&self, idx: usize) -> bool {
        if self.reclaimed {
            if self.phase == 0 {
                self.project_capped_phase[idx] == Some(0)
            } else {
                self.project_capped_phase[idx].is_some()
            }
        } else {
            self.scanned_by_project[idx] < self.per_project_cap
        }
    }

    pub fn filter_chunk(&self, raw: &[CandidateSession]) -> Vec<CandidateSession> {
        raw.iter()
            .filter(|c| {
                if !self.is_project_active(c.project_idx) {
                    return false;
                }
                let key = (
                    Reverse(c.sort_ts_ms),
                    c.session_id.clone(),
                    c.project_id.clone(),
                );
                self.last_key_by_project[c.project_idx]
                    .as_ref()
                    .is_none_or(|prev| &key > prev)
            })
            .cloned()
            .collect()
    }

    pub fn record_scan(&mut self, cand: &CandidateSession) -> bool {
        if self.exhausted_global() || !self.is_project_active(cand.project_idx) {
            return false;
        }
        let key = (
            Reverse(cand.sort_ts_ms),
            cand.session_id.clone(),
            cand.project_id.clone(),
        );
        if self.last_key_by_project[cand.project_idx]
            .as_ref()
            .is_some_and(|prev| &key <= prev)
        {
            return false;
        }
        self.last_key_by_project[cand.project_idx] = Some(key);
        self.scanned_by_project[cand.project_idx] += 1;
        self.total_scanned += 1;
        if !self.reclaimed && self.scanned_by_project[cand.project_idx] == self.per_project_cap {
            self.project_capped_phase[cand.project_idx] = Some(self.phase);
            if self.earliest_capped_cursor[self.phase].is_none() {
                self.earliest_capped_cursor[self.phase] = Some(KeysetCursor {
                    sort_ts_ms: cand.sort_ts_ms,
                    session_id: cand.session_id.clone(),
                    project_id: cand.project_id.clone(),
                });
            }
        }
        true
    }

    pub fn begin_reclaim(&mut self) -> bool {
        if self.reclaimed
            || self.exhausted_global()
            || self.project_capped_phase.iter().all(Option::is_none)
        {
            return false;
        }
        self.reclaimed = true;
        true
    }

    pub fn initial_cursor_for_phase(&self, phase: usize) -> Option<KeysetCursor> {
        if !self.reclaimed {
            return None;
        }
        if phase == 0 {
            self.earliest_capped_cursor[0].clone()
        } else if self.earliest_capped_cursor[0].is_some() {
            None
        } else {
            self.earliest_capped_cursor[1].clone()
        }
    }
}

const SEARCH_PROJECT_BATCH: usize = 512;
const CANDIDATE_SESSIONS_SQL: &str = r#"
WITH probes AS MATERIALIZED (
    SELECT project_id, ord::int AS project_ord,
           ($2::bigint[])[((ord - 1) * $3 + 1)::int:(ord * $3)::int] AS required
    FROM unnest($1::text[]) WITH ORDINALITY p(project_id, ord)
), sample AS (
    SELECT s.blind_hashes, p.required, p.project_ord
    FROM probes p
    CROSS JOIN LATERAL (
        SELECT blind_hashes FROM session_search_index
        WHERE project_id = p.project_id LIMIT 8
    ) s
    LIMIT 128
), ordered_scan AS (
    SELECT $7::text IS NULL AND count(DISTINCT project_ord) FILTER (WHERE blind_hashes @> required) * 4
        >= GREATEST(1, count(DISTINCT project_ord)) AS enabled
    FROM sample
), ordered_meta AS MATERIALIZED (
    SELECT m.session_id COLLATE "C" AS session_id, m.sort_ts_ms, p.project_ord
    FROM probes p
    CROSS JOIN LATERAL (
        SELECT project_id, session_id, sort_ts_ms
        FROM session_search_meta
        WHERE project_id = p.project_id
          AND ($4::text IS NULL OR source_lower = $4)
          AND ($5::bigint IS NULL OR sort_ts_ms >= $5)
          AND ($6::bigint IS NULL OR sort_ts_ms < $6)
          AND ($9::bigint IS NULL OR sort_ts_ms < $9 OR (
              sort_ts_ms = $9 AND (session_id COLLATE "C", project_id COLLATE "C") > ($10::text, $11::text)
          ))
        ORDER BY sort_ts_ms DESC, session_id COLLATE "C"
    ) m
    WHERE (SELECT enabled FROM ordered_scan)
    ORDER BY m.sort_ts_ms DESC, m.session_id COLLATE "C", p.project_ord
    LIMIT 16384
), ranked AS MATERIALIZED (
    SELECT ($1::text[])[m.project_ord] AS project_id, m.session_id, m.sort_ts_ms
    FROM ordered_meta m
    CROSS JOIN LATERAL (
        SELECT FROM session_search_index si
        WHERE si.project_id = ($1::text[])[m.project_ord] AND si.session_id = m.session_id COLLATE "default"
          AND si.blind_hashes @> ($2::bigint[])[((m.project_ord - 1) * $3 + 1)::int:(m.project_ord * $3)::int]
        LIMIT 1
    ) matched
    ORDER BY m.sort_ts_ms DESC, m.session_id COLLATE "C", m.project_ord
    LIMIT $8
), use_ranked AS (
    SELECT (SELECT enabled FROM ordered_scan)
        AND ((SELECT count(*) FROM ranked) = $8 OR NOT EXISTS (SELECT FROM ordered_meta OFFSET 16383)) AS enabled
), probe_term AS (
    SELECT ord
    FROM generate_series(1, $3::int) ord
    ORDER BY (SELECT count(*) FROM sample s WHERE s.required[ord] = ANY(s.blind_hashes)), ord
    LIMIT 1
), probe_hits AS MATERIALIZED (
    SELECT project_id, session_id, blind_hashes
    FROM session_search_index
    WHERE blind_hashes && ARRAY(SELECT required[ord] FROM probes CROSS JOIN probe_term)
      AND ($7 IS NULL OR session_id = $7)
)
SELECT * FROM (
    SELECT * FROM ranked WHERE (SELECT enabled FROM use_ranked)
    UNION ALL
    SELECT m.project_id, m.session_id, m.sort_ts_ms
    FROM probe_hits i
    JOIN probes p USING (project_id)
    JOIN session_search_meta m USING (project_id, session_id)
    WHERE NOT (SELECT enabled FROM use_ranked)
      AND i.blind_hashes @> p.required
      AND ($4 IS NULL OR m.source_lower = $4)
      AND ($5 IS NULL OR m.sort_ts_ms >= $5)
      AND ($6 IS NULL OR m.sort_ts_ms < $6)
      AND ($9 IS NULL OR m.sort_ts_ms < $9 OR (
          m.sort_ts_ms = $9 AND (m.session_id COLLATE "C", m.project_id COLLATE "C") > ($10, $11)
      ))
) candidates
ORDER BY sort_ts_ms DESC, session_id COLLATE "C", project_id COLLATE "C"
LIMIT $8
"#;

pub async fn find_candidate_sessions_multi(
    state: &AppState,
    projects: &[ProjectQueryHashes<'_>],
    opts: &CandidateQueryOptions<'_>,
) -> Result<Vec<CandidateSession>, ApiError> {
    if projects.is_empty() || opts.page_limit <= 0 {
        return Ok(Vec::new());
    }
    let after_ts = opts.after.map(|c| c.sort_ts_ms);
    let after_sid = opts.after.map(|c| c.session_id.as_str());
    let after_pid = opts.after.map(|c| c.project_id.as_str());
    let mut all_candidates = Vec::new();
    for chunk in projects.chunks(SEARCH_PROJECT_BATCH) {
        let max_k = chunk
            .iter()
            .map(|p| p.blind_hashes.len())
            .max()
            .unwrap_or(0);
        if max_k == 0 {
            continue;
        }
        let mut project_ids: Vec<&str> = Vec::with_capacity(chunk.len());
        let mut flat_hashes: Vec<i64> = Vec::with_capacity(chunk.len() * max_k);
        let mut idx_by_pid: HashMap<&str, usize> = HashMap::with_capacity(chunk.len());
        let mut ordered = chunk.iter().collect::<Vec<_>>();
        ordered.sort_unstable_by_key(|p| p.project_id);
        for p in ordered {
            let Some(&first_hash) = p.blind_hashes.first() else {
                continue;
            };
            project_ids.push(p.project_id);
            idx_by_pid.insert(p.project_id, p.project_idx);
            flat_hashes.extend_from_slice(&p.blind_hashes);
            for _ in p.blind_hashes.len()..max_k {
                flat_hashes.push(first_hash);
            }
        }
        if project_ids.is_empty() {
            continue;
        }
        let tokens_per_project = max_k as i64;
        let rows = {
            let db = state.db.get().await.map_err(ApiError::internal)?;
            db.query(
                CANDIDATE_SESSIONS_SQL,
                &[
                    &project_ids,
                    &flat_hashes,
                    &tokens_per_project,
                    &opts.source_filter_lower,
                    &opts.min_ts,
                    &opts.max_ts,
                    &opts.session_filter,
                    &opts.page_limit,
                    &after_ts,
                    &after_sid,
                    &after_pid,
                ],
            )
            .await
            .map_err(ApiError::internal)?
        };
        for row in rows {
            let project_id: String = row.get(0);
            if let Some(&project_idx) = idx_by_pid.get(project_id.as_str()) {
                all_candidates.push(CandidateSession {
                    project_idx,
                    project_id,
                    session_id: row.get(1),
                    sort_ts_ms: row.get(2),
                });
            }
        }
    }
    if projects.len() > SEARCH_PROJECT_BATCH {
        all_candidates.sort_by(|a, b| {
            b.sort_ts_ms
                .cmp(&a.sort_ts_ms)
                .then_with(|| a.session_id.cmp(&b.session_id))
                .then_with(|| a.project_id.cmp(&b.project_id))
        });
        all_candidates.truncate(opts.page_limit as usize);
    }
    Ok(all_candidates)
}

pub async fn find_file_history_candidates_multi(
    state: &AppState,
    projects: &[(usize, &str, i64)],
    page_limit: i64,
    after: Option<&KeysetCursor>,
) -> Result<Vec<CandidateSession>, ApiError> {
    if projects.is_empty() || page_limit <= 0 {
        return Ok(Vec::new());
    }
    let after_ts = after.map(|c| c.sort_ts_ms);
    let after_sid = after.map(|c| c.session_id.as_str());
    let after_pid = after.map(|c| c.project_id.as_str());
    let mut all_candidates = Vec::new();
    for chunk in projects.chunks(MULTI_PROJECT_CHUNK) {
        let mut project_ids: Vec<&str> = Vec::with_capacity(chunk.len());
        let mut file_hashes: Vec<i64> = Vec::with_capacity(chunk.len());
        let mut idx_by_pid: HashMap<&str, usize> = HashMap::with_capacity(chunk.len());
        for &(project_idx, project_id, file_hash) in chunk {
            project_ids.push(project_id);
            file_hashes.push(file_hash);
            idx_by_pid.insert(project_id, project_idx);
        }
        let rows = {
            let db = state.db.get().await.map_err(ApiError::internal)?;
            db.query(
                "SELECT sub.project_id, sub.session_id, sub.sort_ts_ms
                 FROM UNNEST($1::TEXT[], $2::BIGINT[]) AS p(project_id, file_hash)
                 JOIN LATERAL (
                     SELECT m.project_id, m.session_id, m.sort_ts_ms
                     FROM session_search_index si
                     JOIN session_search_meta m
                       ON m.project_id = si.project_id AND m.session_id = si.session_id
                     WHERE si.project_id = p.project_id
                       AND si.file_hashes @> ARRAY[p.file_hash]
                       AND (
                           $4::BIGINT IS NULL
                           OR m.sort_ts_ms < $4
                           OR (
                               m.sort_ts_ms = $4
                               AND (
                                   m.session_id COLLATE \"C\" > $5 COLLATE \"C\"
                                   OR (
                                       m.session_id = $5
                                       AND m.project_id COLLATE \"C\" > $6 COLLATE \"C\"
                                   )
                               )
                           )
                       )
                     ORDER BY m.sort_ts_ms DESC, m.session_id COLLATE \"C\" ASC
                     LIMIT $3
                 ) sub ON TRUE
                 ORDER BY sub.sort_ts_ms DESC, sub.session_id COLLATE \"C\" ASC, sub.project_id COLLATE \"C\" ASC
                 LIMIT $3",
                &[
                    &project_ids,
                    &file_hashes,
                    &page_limit,
                    &after_ts,
                    &after_sid,
                    &after_pid,
                ],
            )
            .await
            .map_err(ApiError::internal)?
        };
        for row in rows {
            let project_id: String = row.get(0);
            if let Some(&project_idx) = idx_by_pid.get(project_id.as_str()) {
                all_candidates.push(CandidateSession {
                    project_idx,
                    project_id,
                    session_id: row.get(1),
                    sort_ts_ms: row.get(2),
                });
            }
        }
    }
    if projects.len() > MULTI_PROJECT_CHUNK {
        all_candidates.sort_by(|a, b| {
            b.sort_ts_ms
                .cmp(&a.sort_ts_ms)
                .then_with(|| a.session_id.cmp(&b.session_id))
                .then_with(|| a.project_id.cmp(&b.project_id))
        });
        all_candidates.truncate(page_limit as usize);
    }
    Ok(all_candidates)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_two_reclaim_keeps_top_of_window_when_project_capped_in_phase_one() {
        let mut tracker = ProjectScanTracker::new(2, 2);
        tracker.set_phase(0);
        for i in 0..MAX_SCANNED_PER_PROJECT_MULTI {
            let cand = CandidateSession {
                project_idx: 0,
                project_id: "proj-a".into(),
                session_id: format!("a-hot-{i:04}"),
                sort_ts_ms: 100_000 - i as i64,
            };
            assert!(tracker.record_scan(&cand));
        }

        tracker.set_phase(1);
        assert!(!tracker.is_project_active(0));
        assert!(tracker.is_project_active(1));

        for i in 0..MAX_SCANNED_PER_PROJECT_MULTI {
            let cand = CandidateSession {
                project_idx: 1,
                project_id: "proj-b".into(),
                session_id: format!("b-cold-{i:04}"),
                sort_ts_ms: 50_000 - i as i64,
            };
            assert!(tracker.record_scan(&cand));
        }

        assert!(tracker.begin_reclaim());
        tracker.set_phase(0);
        assert!(tracker.is_project_active(0));
        assert!(!tracker.is_project_active(1));
        assert!(tracker.initial_cursor_for_phase(0).is_some());

        tracker.set_phase(1);
        assert!(tracker.is_project_active(0));
        assert!(tracker.is_project_active(1));
        assert!(tracker.initial_cursor_for_phase(1).is_none());

        let a_top_cold = CandidateSession {
            project_idx: 0,
            project_id: "proj-a".into(),
            session_id: "a-cold-top".into(),
            sort_ts_ms: 55_000,
        };
        let b_already_scanned = CandidateSession {
            project_idx: 1,
            project_id: "proj-b".into(),
            session_id: "b-cold-0000".into(),
            sort_ts_ms: 50_000,
        };
        let kept = tracker.filter_chunk(&[a_top_cold, b_already_scanned]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].session_id, "a-cold-top");
    }

    #[test]
    fn five_thousand_hot_false_positives_never_starve_other_project_cold_window() {
        let mut tracker = ProjectScanTracker::new(2, 2);
        tracker.set_phase(0);
        let mut hot_scanned = 0usize;
        for i in 0..MAX_SCANNED_CANDIDATES {
            let cand = CandidateSession {
                project_idx: 0,
                project_id: "proj-a".into(),
                session_id: format!("a-hot-{i:04}"),
                sort_ts_ms: 200_000 - i as i64,
            };
            if tracker.record_scan(&cand) {
                hot_scanned += 1;
            }
        }
        assert_eq!(hot_scanned, MAX_SCANNED_PER_PROJECT_MULTI);
        assert!(!tracker.exhausted_global());

        tracker.set_phase(1);
        assert!(!tracker.is_project_active(0));
        assert!(tracker.is_project_active(1));
        let cold_hit = CandidateSession {
            project_idx: 1,
            project_id: "proj-b".into(),
            session_id: "b-cold-hit".into(),
            sort_ts_ms: 10_000,
        };
        assert!(tracker.record_scan(&cold_hit));
        assert_eq!(tracker.total_scanned, MAX_SCANNED_PER_PROJECT_MULTI + 1);

        assert!(tracker.begin_reclaim());
        tracker.set_phase(0);
        let mut reclaimed = 0usize;
        for i in MAX_SCANNED_PER_PROJECT_MULTI..MAX_SCANNED_CANDIDATES {
            let cand = CandidateSession {
                project_idx: 0,
                project_id: "proj-a".into(),
                session_id: format!("a-hot-{i:04}"),
                sort_ts_ms: 200_000 - i as i64,
            };
            if tracker.record_scan(&cand) {
                reclaimed += 1;
            }
        }
        assert_eq!(
            reclaimed,
            MAX_SCANNED_CANDIDATES - MAX_SCANNED_PER_PROJECT_MULTI - 1
        );
        assert!(tracker.exhausted_global());
    }
}
