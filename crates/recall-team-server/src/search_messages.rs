use std::collections::HashMap;

use team_proto::federation::{TeamHit, TeamQueryResponse};
use team_proto::tokenizer::{hmac_query_terms_i64, tokenize_blind_v1};
use zeroize::Zeroizing;

use crate::crypto::{decrypt_blob, now_ms, session_aad};
use crate::ingest::EncryptedHeader;
use crate::lineage_score::DAY_MS;
use crate::search::{hit_sort_ts, matches_query_tokens, query_terms, unwrap_dek_for_query};
use crate::search_query::{
    CandidateQueryOptions, HOT_WINDOW_DAYS, KeysetCursor, MULTI_PROJECT_CHUNK, ProjectQueryHashes,
    ProjectScanTracker, find_candidate_sessions_multi,
};
use crate::session_chunks::{decrypt_verified_messages, fetch_session_rows_and_chunks};
use crate::state::{AccessibleProject, ApiError, AppState, AuthUser};

const FETCH_MESSAGE_SESSIONS_SQL: &str = "SELECT s.project_id, s.session_id, s.author_label,
       s.source, s.source_id, s.started_at, s.updated_at, s.outcome_badge, s.web_url,
       s.encrypted_header, s.encrypted_messages
 FROM UNNEST($1::TEXT[], $2::TEXT[]) AS req(project_id, session_id)
 JOIN sessions s ON s.project_id = req.project_id AND s.session_id = req.session_id
 WHERE s.retract_state = 'active'";

fn sort_message_hits(hits: &mut [TeamHit]) {
    hits.sort_by(|a, b| {
        hit_sort_ts(b)
            .cmp(&hit_sort_ts(a))
            .then_with(|| a.session_id.cmp(&b.session_id))
            .then_with(|| a.message_seq.cmp(&b.message_seq))
    });
}

pub async fn search_messages(
    state: &AppState,
    user: &AuthUser,
    projects: &[AccessibleProject],
    query: &str,
    session_filter: Option<&str>,
    limit: usize,
    surface: &str,
) -> Result<TeamQueryResponse, ApiError> {
    if limit == 0 || projects.is_empty() {
        return Ok(TeamQueryResponse::Hits { hits: Vec::new() });
    }
    let query_tokens = tokenize_blind_v1(query);
    if query_tokens.is_empty() {
        return Ok(TeamQueryResponse::Hits { hits: Vec::new() });
    }
    let needle = query.trim().to_lowercase();

    let mut deks = Vec::with_capacity(projects.len());
    let terms = query_terms(&query_tokens);
    let mut project_queries = Vec::with_capacity(projects.len());
    for (idx, project) in projects.iter().enumerate() {
        let dek = unwrap_dek_for_query(state, user, project)?;
        let blind_hashes = hmac_query_terms_i64(&dek, &terms);
        deks.push(dek);
        if !blind_hashes.is_empty() {
            project_queries.push(ProjectQueryHashes {
                project_idx: idx,
                project_id: &project.project_id,
                blind_hashes,
            });
        }
    }
    if project_queries.is_empty() {
        return Ok(TeamQueryResponse::Hits { hits: Vec::new() });
    }

    let mut hits: Vec<TeamHit> = Vec::new();
    let mut audited_sessions: Vec<(String, String, &'static str)> = Vec::new();
    let mut cutoff_ts: Option<i64> = None;

    let page_limit = limit.clamp(100, 500) as i64;
    let mut tracker = ProjectScanTracker::new(projects.len(), project_queries.len());
    let hot_cutoff = now_ms().saturating_sub(HOT_WINDOW_DAYS * DAY_MS);
    let phases = [(Some(hot_cutoff), None), (None, Some(hot_cutoff))];

    'tiers: for tier in 0..2 {
        if tier == 1 && (hits.len() >= limit || !tracker.begin_reclaim()) {
            break;
        }
        for (phase_idx, (min_ts, max_ts)) in phases.into_iter().enumerate() {
            if tracker.exhausted_global() {
                break 'tiers;
            }
            if tier == 0
                && hits.len() >= limit
                && let Some(cut) = cutoff_ts
                && max_ts.is_some_and(|m| m <= cut)
            {
                continue;
            }
            tracker.set_phase(phase_idx);
            let mut cursor = tracker.initial_cursor_for_phase(phase_idx);
            loop {
                if tracker.exhausted_global() {
                    break 'tiers;
                }
                let active_queries: Vec<ProjectQueryHashes<'_>> = project_queries
                    .iter()
                    .filter(|q| tracker.is_project_active(q.project_idx))
                    .cloned()
                    .collect();
                if active_queries.is_empty() {
                    break;
                }
                let opts = CandidateQueryOptions {
                    source_filter_lower: None,
                    session_filter,
                    min_ts,
                    max_ts,
                    page_limit,
                    after: cursor.as_ref(),
                };
                let candidates =
                    find_candidate_sessions_multi(state, &active_queries, &opts).await?;
                if candidates.is_empty() {
                    break;
                }
                let exhausted = candidates.len() < page_limit as usize;
                let last_cand = candidates.last().cloned();
                let mut hit_cutoff = false;
                'chunks: for raw_chunk in candidates.chunks(25) {
                    if let Some(cut) = cutoff_ts
                        && raw_chunk[0].sort_ts_ms < cut
                    {
                        hit_cutoff = true;
                        break 'chunks;
                    }
                    if tracker.exhausted_global() {
                        break 'tiers;
                    }
                    let chunk = tracker.filter_chunk(raw_chunk);
                    if chunk.is_empty() {
                        continue;
                    }
                    let (mut row_map, msg_chunks) = fetch_session_rows_and_chunks(
                        state,
                        &chunk,
                        FETCH_MESSAGE_SESSIONS_SQL,
                        &["messages"],
                    )
                    .await?;
                    for cand in &chunk {
                        if let Some(cut) = cutoff_ts
                            && cand.sort_ts_ms < cut
                        {
                            hit_cutoff = true;
                            break 'chunks;
                        }
                        if tracker.exhausted_global() {
                            break 'tiers;
                        }
                        if !tracker.record_scan(cand) {
                            continue;
                        }
                        let Some(row) =
                            row_map.remove(&(cand.project_id.clone(), cand.session_id.clone()))
                        else {
                            continue;
                        };
                        let project = &projects[cand.project_idx];
                        let dek = &deks[cand.project_idx];
                        let started_at: i64 = row.get(5);
                        let updated_at: Option<i64> = row.get(6);
                        let enc_header: Vec<u8> = row.get(9);
                        let enc_messages: Vec<u8> = row.get(10);
                        let Ok(header_bytes) = decrypt_blob(
                            dek,
                            &session_aad(
                                &user.tenant_id,
                                &project.project_id,
                                &cand.session_id,
                                "header",
                            ),
                            &enc_header,
                        ) else {
                            tracing::warn!(
                                session_id = %cand.session_id,
                                project_id = %project.project_id,
                                "skipping unreadable session header"
                            );
                            continue;
                        };
                        let Ok(header) = serde_json::from_slice::<EncryptedHeader>(&header_bytes)
                        else {
                            tracing::warn!(
                                session_id = %cand.session_id,
                                project_id = %project.project_id,
                                "skipping corrupt session header"
                            );
                            continue;
                        };
                        let msg_slice = msg_chunks
                            .get(&(
                                project.project_id.clone(),
                                cand.session_id.clone(),
                                "messages".to_string(),
                            ))
                            .map_or(&[][..], Vec::as_slice);
                        let Ok((messages, _)) = decrypt_verified_messages(
                            dek,
                            &user.tenant_id,
                            &project.project_id,
                            &cand.session_id,
                            &header,
                            &enc_messages,
                            msg_slice,
                        ) else {
                            tracing::warn!(
                                session_id = %cand.session_id,
                                project_id = %project.project_id,
                                "skipping unreadable session messages"
                            );
                            continue;
                        };
                        let mut matched_any = false;
                        for msg in messages {
                            if matches_query_tokens(&query_tokens, &needle, &msg.content) {
                                matched_any = true;
                                hits.push(TeamHit {
                                    session_id: cand.session_id.clone(),
                                    source: row.get(3),
                                    title: Some(header.title.clone()),
                                    excerpt: Some(msg.content.chars().take(240).collect()),
                                    author: row.get(2),
                                    outcome_badge: row.get(7),
                                    web_url: row.get(8),
                                    repo_remote: Some(project.canonical_remote.clone()),
                                    source_id: Some(row.get(4)),
                                    started_at: Some(started_at),
                                    updated_at,
                                    message_seq: Some(msg.seq),
                                    role: Some(msg.role),
                                    event_kind: None,
                                    event_target: None,
                                    event_seq: None,
                                    messages: Vec::new(),
                                });
                            }
                        }
                        if matched_any && project.effective_role.requires_read_audit() {
                            audited_sessions.push((
                                project.project_id.clone(),
                                cand.session_id.clone(),
                                project.effective_role.as_str(),
                            ));
                        }
                        if hits.len() >= limit {
                            sort_message_hits(&mut hits);
                            cutoff_ts = Some(hit_sort_ts(&hits[limit - 1]));
                        }
                    }
                }
                if hit_cutoff || exhausted {
                    break;
                }
                cursor = last_cand.map(|c| KeysetCursor {
                    sort_ts_ms: c.sort_ts_ms,
                    session_id: c.session_id,
                    project_id: c.project_id,
                });
            }
        }
    }

    if !audited_sessions.is_empty() {
        let db = state.db.get().await.map_err(ApiError::internal)?;
        let ts = now_ms();
        let pids: Vec<&str> = audited_sessions
            .iter()
            .map(|(p, _, _)| p.as_str())
            .collect();
        let sids: Vec<&str> = audited_sessions
            .iter()
            .map(|(_, s, _)| s.as_str())
            .collect();
        let roles: Vec<&str> = audited_sessions.iter().map(|(_, _, r)| *r).collect();
        db.execute(
            "INSERT INTO read_audit_logs (
                tenant_id, project_id, session_id, viewer_user_id,
                viewer_email, viewer_role, surface, viewed_at_ms
             )
             SELECT $1, a.project_id, a.session_id, $2, $3, a.viewer_role, $4, $5
             FROM UNNEST($6::TEXT[], $7::TEXT[], $8::TEXT[]) AS a(project_id, session_id, viewer_role)",
            &[
                &user.tenant_id,
                &user.user_id,
                &user.email,
                &surface,
                &ts,
                &pids,
                &sids,
                &roles,
            ],
        )
        .await
        .map_err(ApiError::internal)?;
    }

    sort_message_hits(&mut hits);
    hits.truncate(limit);
    Ok(TeamQueryResponse::Hits { hits })
}

pub async fn list_sessions(
    state: &AppState,
    user: &AuthUser,
    projects: &[&AccessibleProject],
    author_filter: Option<&str>,
    limit: usize,
) -> Result<TeamQueryResponse, ApiError> {
    if limit == 0 || projects.is_empty() {
        return Ok(TeamQueryResponse::Hits { hits: Vec::new() });
    }
    let project_by_id: HashMap<&str, &AccessibleProject> = projects
        .iter()
        .map(|p| (p.project_id.as_str(), *p))
        .collect();
    let limit_i64 = limit as i64;
    let mut rows = Vec::new();
    for chunk in projects.chunks(MULTI_PROJECT_CHUNK) {
        let project_ids: Vec<&str> = chunk.iter().map(|p| p.project_id.as_str()).collect();
        let db = state.db.get().await.map_err(ApiError::internal)?;
        let chunk_rows = db
            .query(
                "SELECT sub.project_id, sub.session_id, sub.author_label, sub.source,
                        sub.source_id, sub.started_at, sub.updated_at, sub.outcome_badge,
                        sub.web_url, sub.encrypted_header, sub.sort_ts_ms
                 FROM UNNEST($1::TEXT[]) AS p(project_id)
                 JOIN LATERAL (
                     SELECT s.project_id, s.session_id, s.author_label, s.source, s.source_id,
                            s.started_at, s.updated_at, s.outcome_badge, s.web_url,
                            s.encrypted_header,
                            CASE
                                WHEN COALESCE(s.updated_at, s.started_at) > 0
                                     AND COALESCE(s.updated_at, s.started_at) < 100000000000
                                THEN COALESCE(s.updated_at, s.started_at) * 1000
                                ELSE COALESCE(s.updated_at, s.started_at)
                            END AS sort_ts_ms
                     FROM sessions s
                     WHERE s.project_id = p.project_id
                       AND s.retract_state = 'active'
                       AND ($2::TEXT IS NULL OR s.author_label = $2)
                     ORDER BY (CASE
                                   WHEN COALESCE(s.updated_at, s.started_at) > 0
                                        AND COALESCE(s.updated_at, s.started_at) < 100000000000
                                   THEN COALESCE(s.updated_at, s.started_at) * 1000
                                   ELSE COALESCE(s.updated_at, s.started_at)
                               END) DESC, s.session_id ASC
                     LIMIT $3
                 ) sub ON TRUE
                 ORDER BY sub.sort_ts_ms DESC, sub.session_id ASC
                 LIMIT $3",
                &[&project_ids, &author_filter, &limit_i64],
            )
            .await
            .map_err(ApiError::internal)?;
        rows.extend(chunk_rows);
    }

    if projects.len() > MULTI_PROJECT_CHUNK {
        rows.sort_by(|a, b| {
            let ts_b: i64 = b.get(10);
            let ts_a: i64 = a.get(10);
            let sid_a: &str = a.get(1);
            let sid_b: &str = b.get(1);
            ts_b.cmp(&ts_a).then_with(|| sid_a.cmp(sid_b))
        });
        rows.truncate(limit);
    }

    let mut dek_map: HashMap<String, Zeroizing<[u8; 32]>> = HashMap::new();
    let mut hits = Vec::with_capacity(rows.len());
    for row in rows {
        let project_id: String = row.get(0);
        let Some(&project) = project_by_id.get(project_id.as_str()) else {
            continue;
        };
        if !dek_map.contains_key(&project_id) {
            let dek = unwrap_dek_for_query(state, user, project)?;
            dek_map.insert(project_id.clone(), dek);
        }
        let dek = &dek_map[&project_id];
        let session_id: String = row.get(1);
        let enc_header: Vec<u8> = row.get(9);
        let Ok(header_bytes) = decrypt_blob(
            dek,
            &session_aad(&user.tenant_id, &project_id, &session_id, "header"),
            &enc_header,
        ) else {
            tracing::warn!(
                session_id = %session_id,
                project_id = %project_id,
                "skipping unreadable session header"
            );
            continue;
        };
        let Ok(header) = serde_json::from_slice::<EncryptedHeader>(&header_bytes) else {
            tracing::warn!(
                session_id = %session_id,
                project_id = %project_id,
                "skipping corrupt session header"
            );
            continue;
        };
        hits.push(TeamHit {
            session_id,
            source: row.get(3),
            title: Some(header.title),
            excerpt: header.excerpt,
            author: row.get(2),
            outcome_badge: row.get(7),
            web_url: row.get(8),
            repo_remote: Some(project.canonical_remote.clone()),
            source_id: Some(row.get(4)),
            started_at: Some(row.get(5)),
            updated_at: row.get(6),
            message_seq: None,
            role: None,
            event_kind: None,
            event_target: None,
            event_seq: None,
            messages: Vec::new(),
        });
    }
    hits.sort_by(|a, b| {
        hit_sort_ts(b)
            .cmp(&hit_sort_ts(a))
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    hits.truncate(limit);
    Ok(TeamQueryResponse::Hits { hits })
}
