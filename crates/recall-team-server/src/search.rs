use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use team_proto::federation::{
    TeamErrorCode, TeamHit, TeamQueryError, TeamQueryRequest, TeamQueryResponse,
};
use team_proto::remote::normalize_remote;
use team_proto::tokenizer::{hmac_query_terms_i64, tokenize_blind_v1};
use zeroize::Zeroizing;

use crate::crypto::{MAX_DECOMPRESSED_BLOB_BYTES, decrypt_blob, now_ms, session_aad};
use crate::ingest::{EncryptedHeader, collect_event_paths};
use crate::lineage_score::{DAY_MS, to_epoch_ms};
use crate::search_messages::{list_sessions, search_messages};
use crate::search_query::{
    CandidateQueryOptions, HOT_WINDOW_DAYS, KeysetCursor, ProjectQueryHashes, ProjectScanTracker,
    find_candidate_sessions_multi,
};
use crate::session_chunks::{
    decrypt_verified_events, decrypt_verified_messages, fetch_session_rows_and_chunks,
};
use crate::session_ops::{file_history, get_session, retract_session};
use crate::state::{
    AccessibleProject, ApiError, AppState, AuthUser, authenticate, list_accessible_projects,
    matches_remote, project_exists_in_tenant,
};

const FETCH_SESSIONS_SQL: &str = "SELECT s.project_id, s.session_id, s.author_label, s.source,
       s.source_id, s.started_at, s.updated_at, s.outcome_badge, s.web_url, s.git_branch,
       s.encrypted_header, s.encrypted_messages, s.encrypted_events
 FROM UNNEST($1::TEXT[], $2::TEXT[]) AS req(project_id, session_id)
 JOIN sessions s ON s.project_id = req.project_id AND s.session_id = req.session_id
 WHERE s.retract_state = 'active'";

pub async fn handle_query(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<TeamQueryRequest>,
) -> Result<Json<TeamQueryResponse>, ApiError> {
    let user = match authenticate(&state, &method, &headers).await {
        Ok(user) => user,
        Err(err) if err.code == "account_revoked" => {
            return Ok(Json(TeamQueryResponse::Error {
                error: TeamQueryError {
                    code: TeamErrorCode::AccountRevoked,
                    message: err.message,
                    purge_repo_remote: None,
                },
            }));
        }
        Err(err) => return Err(err),
    };
    let surface = headers
        .get("x-recall-surface")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("cli_or_mcp")
        .to_string();

    let accessible = list_accessible_projects(&state, &user).await?;
    let response = match req {
        TeamQueryRequest::SearchSessions {
            query,
            source,
            repo_remote,
            limit,
        } => {
            let projects =
                filter_projects(&state, &user, &accessible, repo_remote.as_deref()).await?;
            match projects {
                ProjectFilter::Revoked(remote) => revoked_project_response(remote),
                ProjectFilter::Allowed(list) => {
                    search_sessions(
                        &state,
                        &user,
                        &list,
                        &query,
                        source.as_deref(),
                        limit.unwrap_or(20) as usize,
                    )
                    .await?
                }
            }
        }
        TeamQueryRequest::SearchMessages {
            query,
            session_id,
            limit,
        } => {
            search_messages(
                &state,
                &user,
                &accessible,
                &query,
                session_id.as_deref(),
                limit.unwrap_or(20) as usize,
                &surface,
            )
            .await?
        }
        TeamQueryRequest::ListSessions {
            repo_remote,
            author,
            limit,
        } => {
            let projects =
                filter_projects(&state, &user, &accessible, repo_remote.as_deref()).await?;
            match projects {
                ProjectFilter::Revoked(remote) => revoked_project_response(remote),
                ProjectFilter::Allowed(list) => {
                    list_sessions(
                        &state,
                        &user,
                        &list,
                        author.as_deref(),
                        limit.unwrap_or(20) as usize,
                    )
                    .await?
                }
            }
        }
        TeamQueryRequest::GetSession { session_id } => {
            get_session(&state, &user, &accessible, &session_id, &surface).await?
        }
        TeamQueryRequest::FileHistory {
            path,
            repo_remote,
            limit,
        } => {
            let projects =
                filter_projects(&state, &user, &accessible, repo_remote.as_deref()).await?;
            match projects {
                ProjectFilter::Revoked(remote) => revoked_project_response(remote),
                ProjectFilter::Allowed(list) => {
                    file_history(&state, &user, &list, &path, limit.unwrap_or(20) as usize).await?
                }
            }
        }
        TeamQueryRequest::RetractSession { session_id } => {
            retract_session(&state, &user, &accessible, &session_id).await?
        }
    };
    Ok(Json(response))
}

enum ProjectFilter<'a> {
    Allowed(Vec<&'a AccessibleProject>),
    Revoked(String),
}

async fn filter_projects<'a>(
    state: &AppState,
    user: &AuthUser,
    accessible: &'a [AccessibleProject],
    repo_remote: Option<&str>,
) -> Result<ProjectFilter<'a>, ApiError> {
    let Some(remote) = repo_remote.map(normalize_remote).filter(|r| !r.is_empty()) else {
        return Ok(ProjectFilter::Allowed(accessible.iter().collect()));
    };
    let matched: Vec<&AccessibleProject> = accessible
        .iter()
        .filter(|p| matches_remote(p, &remote))
        .collect();
    if matched.is_empty() && project_exists_in_tenant(state, &user.tenant_id, &remote).await? {
        return Ok(ProjectFilter::Revoked(remote));
    }
    Ok(ProjectFilter::Allowed(matched))
}

fn revoked_project_response(remote: String) -> TeamQueryResponse {
    TeamQueryResponse::Error {
        error: TeamQueryError {
            code: TeamErrorCode::ProjectRevoked,
            message: format!(
                "Access to repository {remote} was revoked. Contact your administrator if you still need access."
            ),
            purge_repo_remote: Some(remote),
        },
    }
}

pub fn unwrap_dek_for_query(
    state: &AppState,
    user: &AuthUser,
    project: &AccessibleProject,
) -> Result<Zeroizing<[u8; 32]>, ApiError> {
    state
        .unwrap_project_dek_epoch(
            &user.tenant_id,
            user.tenant_kms_revoked,
            user.tenant_key_epoch,
            &project.project_id,
            &project.wrapped_dek,
        )
        .map_err(|err| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "kms_unavailable",
                err.to_string(),
            )
        })
}

pub fn matches_query_tokens(
    query_tokens: &BTreeSet<String>,
    needle_lower: &str,
    text: &str,
) -> bool {
    if query_tokens.is_empty() {
        !needle_lower.is_empty() && text.to_lowercase().contains(needle_lower)
    } else {
        query_tokens.is_subset(&tokenize_blind_v1(text))
    }
}

pub fn hit_sort_ts(hit: &TeamHit) -> i64 {
    to_epoch_ms(hit.updated_at.or(hit.started_at).unwrap_or(0))
}

pub(crate) fn query_terms(tokens: &BTreeSet<String>) -> Vec<&str> {
    let mut terms: Vec<_> = tokens.iter().map(String::as_str).collect();
    terms.sort_by_key(|term| std::cmp::Reverse(term.len()));
    terms
}

pub async fn search_sessions(
    state: &AppState,
    user: &AuthUser,
    projects: &[&AccessibleProject],
    query: &str,
    source_filter: Option<&str>,
    limit: usize,
) -> Result<TeamQueryResponse, ApiError> {
    let mut hits = Vec::new();
    if limit == 0 || projects.is_empty() {
        return Ok(TeamQueryResponse::Hits { hits });
    }
    let query_tokens = tokenize_blind_v1(query);
    if query_tokens.is_empty() {
        return Ok(TeamQueryResponse::Hits { hits });
    }
    let source_lower = source_filter.map(|s| s.to_ascii_lowercase());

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
        return Ok(TeamQueryResponse::Hits { hits });
    }

    let page_limit = limit.clamp(100, 500) as i64;
    let mut tracker = ProjectScanTracker::new(projects.len(), project_queries.len());
    let hot_cutoff = now_ms().saturating_sub(HOT_WINDOW_DAYS * DAY_MS);
    let phases = [(Some(hot_cutoff), None), (None, Some(hot_cutoff))];

    'tiers: for tier in 0..2 {
        if tier == 1 && (hits.len() >= limit || !tracker.begin_reclaim()) {
            break;
        }
        for (phase_idx, (min_ts, max_ts)) in phases.into_iter().enumerate() {
            if hits.len() >= limit || tracker.exhausted_global() {
                break 'tiers;
            }
            tracker.set_phase(phase_idx);
            let mut cursor = tracker.initial_cursor_for_phase(phase_idx);
            loop {
                if hits.len() >= limit || tracker.exhausted_global() {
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
                    source_filter_lower: source_lower.as_deref(),
                    session_filter: None,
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
                for raw_chunk in candidates.chunks(25) {
                    if hits.len() >= limit || tracker.exhausted_global() {
                        break 'tiers;
                    }
                    let chunk = tracker.filter_chunk(raw_chunk);
                    if chunk.is_empty() {
                        continue;
                    }
                    let (mut row_map, chunk_map) = fetch_session_rows_and_chunks(
                        state,
                        &chunk,
                        FETCH_SESSIONS_SQL,
                        &["messages", "events"],
                    )
                    .await?;
                    for cand in &chunk {
                        if hits.len() >= limit || tracker.exhausted_global() {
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
                        let project = projects[cand.project_idx];
                        let dek = &deks[cand.project_idx];
                        let source: String = row.get(3);
                        if let Some(sf) = source_filter
                            && !source.eq_ignore_ascii_case(sf)
                        {
                            continue;
                        }
                        let git_branch: Option<String> = row.get(9);
                        let enc_header: Vec<u8> = row.get(10);
                        let enc_messages: Vec<u8> = row.get(11);
                        let enc_events: Vec<u8> = row.get(12);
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
                        let msg_slice = chunk_map
                            .get(&(
                                project.project_id.clone(),
                                cand.session_id.clone(),
                                "messages".to_string(),
                            ))
                            .map_or(&[][..], Vec::as_slice);
                        let Ok((messages, msg_bytes)) = decrypt_verified_messages(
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
                        let ev_slice = chunk_map
                            .get(&(
                                project.project_id.clone(),
                                cand.session_id.clone(),
                                "events".to_string(),
                            ))
                            .map_or(&[][..], Vec::as_slice);
                        let Ok((events, ev_bytes)) = decrypt_verified_events(
                            dek,
                            &user.tenant_id,
                            &project.project_id,
                            &cand.session_id,
                            &header,
                            &enc_events,
                            ev_slice,
                        ) else {
                            tracing::warn!(
                                session_id = %cand.session_id,
                                project_id = %project.project_id,
                                "skipping unreadable session events"
                            );
                            continue;
                        };
                        if msg_bytes.saturating_add(ev_bytes) > MAX_DECOMPRESSED_BLOB_BYTES as usize
                        {
                            continue;
                        }

                        let mut missing = query_tokens.clone();
                        let mut best = None;
                        let mut best_score = 0;
                        for message in &messages {
                            let tokens = tokenize_blind_v1(&message.content);
                            let mut score = 0;
                            for token in query_tokens.intersection(&tokens) {
                                missing.remove(token);
                                score += 1;
                            }
                            if score > 0 && score >= best_score {
                                best = Some(&message.content);
                                best_score = score;
                            }
                        }
                        if !missing.is_empty() {
                            let paths = collect_event_paths(&events);
                            let fields = std::iter::once(&header.title)
                                .chain(header.summary.as_ref().or(header.excerpt.as_ref()))
                                .chain(git_branch.as_ref())
                                .chain(&paths);
                            for field in fields {
                                let tokens = tokenize_blind_v1(field);
                                missing.retain(|token| !tokens.contains(token));
                                if missing.is_empty() {
                                    break;
                                }
                            }
                            if !missing.is_empty() {
                                continue;
                            }
                        }
                        let matched_excerpt = best
                            .map(|text| text.chars().take(240).collect())
                            .or_else(|| header.excerpt.clone());

                        hits.push(TeamHit {
                            session_id: cand.session_id.clone(),
                            source,
                            title: Some(header.title),
                            excerpt: matched_excerpt,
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
                }
                if exhausted {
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

    hits.sort_by(|a, b| {
        hit_sort_ts(b)
            .cmp(&hit_sort_ts(a))
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    hits.truncate(limit);
    Ok(TeamQueryResponse::Hits { hits })
}
