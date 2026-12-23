use std::collections::HashMap;
use std::sync::Arc;

use team_proto::federation::{TeamHit, TeamQueryResponse};
use team_proto::tokenizer::{hmac_file_path_query_i64, normalize_file_path};

use crate::crypto::{decrypt_blob, now_ms, session_aad};
use crate::ingest::EncryptedHeader;
use crate::search::{hit_sort_ts, unwrap_dek_for_query};
use crate::search_query::find_file_history_candidates_multi;
use crate::session_chunks::{
    decrypt_verified_events, decrypt_verified_messages, fetch_session_rows_and_chunks,
    load_chunks_for_single,
};
use crate::session_retract::retract_session_and_forks;
use crate::state::{AccessibleProject, ApiError, AppState, AuthUser};
use tokio_postgres::IsolationLevel;

const FETCH_FILE_SESSIONS_SQL: &str = "SELECT s.project_id, s.session_id, s.author_label,
       s.source, s.source_id, s.started_at, s.updated_at, s.outcome_badge, s.web_url,
       s.encrypted_header, s.encrypted_events
 FROM UNNEST($1::TEXT[], $2::TEXT[]) AS req(project_id, session_id)
 JOIN sessions s ON s.project_id = req.project_id AND s.session_id = req.session_id
 WHERE s.retract_state = 'active'";

fn path_matches_segment_boundary(candidate: &str, norm_query: &str) -> bool {
    let norm = normalize_file_path(candidate);
    norm == norm_query
        || norm
            .strip_suffix(norm_query)
            .is_some_and(|prefix| prefix.ends_with('/'))
}

pub async fn get_session(
    state: &Arc<AppState>,
    user: &AuthUser,
    projects: &[AccessibleProject],
    session_id: &str,
    surface: &str,
) -> Result<TeamQueryResponse, ApiError> {
    if projects.is_empty() {
        return Ok(TeamQueryResponse::Hits { hits: Vec::new() });
    }
    let project_ids: Vec<&str> = projects.iter().map(|p| p.project_id.as_str()).collect();
    let project_by_id: HashMap<&str, &AccessibleProject> = projects
        .iter()
        .map(|p| (p.project_id.as_str(), p))
        .collect();
    let (row, msg_chunks) = {
        let mut db = state.db.get().await.map_err(ApiError::internal)?;
        let tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(ApiError::internal)?;
        let row = tx
            .query_opt(
                "SELECT project_id, author_label, source, source_id, started_at, updated_at,
                        outcome_badge, web_url, encrypted_header, encrypted_messages
                 FROM sessions
                 WHERE project_id = ANY($1::TEXT[]) AND session_id = $2 AND retract_state = 'active'
                 LIMIT 1",
                &[&project_ids, &session_id],
            )
            .await
            .map_err(ApiError::internal)?;
        let chunks = if let Some(ref r) = row {
            let pid: String = r.get(0);
            load_chunks_for_single(&tx, &pid, session_id, "messages")
                .await
                .map_err(ApiError::internal)?
        } else {
            Vec::new()
        };
        tx.commit().await.map_err(ApiError::internal)?;
        (row, chunks)
    };
    let Some(row) = row else {
        return Ok(TeamQueryResponse::Hits { hits: Vec::new() });
    };
    let project_id: String = row.get(0);
    let Some(&project) = project_by_id.get(project_id.as_str()) else {
        return Ok(TeamQueryResponse::Hits { hits: Vec::new() });
    };
    let dek = unwrap_dek_for_query(state, user, project)?;
    let enc_header: Vec<u8> = row.get(8);
    let enc_messages: Vec<u8> = row.get(9);
    let header: EncryptedHeader = serde_json::from_slice(
        &decrypt_blob(
            &dek,
            &session_aad(&user.tenant_id, &project.project_id, session_id, "header"),
            &enc_header,
        )
        .map_err(ApiError::internal)?,
    )
    .map_err(ApiError::internal)?;
    let (messages, _) = decrypt_verified_messages(
        &dek,
        &user.tenant_id,
        &project.project_id,
        session_id,
        &header,
        &enc_messages,
        &msg_chunks,
    )
    .map_err(ApiError::internal)?;

    if project.effective_role.requires_read_audit() {
        let db = state.db.get().await.map_err(ApiError::internal)?;
        db.execute(
            "INSERT INTO read_audit_logs (
                tenant_id, project_id, session_id, viewer_user_id,
                viewer_email, viewer_role, surface, viewed_at_ms
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &user.tenant_id,
                &project.project_id,
                &session_id,
                &user.user_id,
                &user.email,
                &project.effective_role.as_str(),
                &surface,
                &now_ms(),
            ],
        )
        .await
        .map_err(ApiError::internal)?;
    }

    Ok(TeamQueryResponse::Hits {
        hits: vec![TeamHit {
            session_id: session_id.to_string(),
            source: row.get(2),
            title: Some(header.title),
            excerpt: header.excerpt,
            author: row.get(1),
            outcome_badge: row.get(6),
            web_url: row.get(7),
            repo_remote: Some(project.canonical_remote.clone()),
            source_id: Some(row.get(3)),
            started_at: Some(row.get(4)),
            updated_at: row.get(5),
            message_seq: None,
            role: None,
            event_kind: None,
            event_target: None,
            event_seq: None,
            messages,
        }],
    })
}

pub async fn file_history(
    state: &Arc<AppState>,
    user: &AuthUser,
    projects: &[&AccessibleProject],
    path: &str,
    limit: usize,
) -> Result<TeamQueryResponse, ApiError> {
    if limit == 0 || projects.is_empty() {
        return Ok(TeamQueryResponse::Hits { hits: Vec::new() });
    }
    let norm_query = normalize_file_path(path);
    if norm_query.is_empty() {
        return Ok(TeamQueryResponse::Hits { hits: Vec::new() });
    }

    let mut deks = Vec::with_capacity(projects.len());
    let mut query_entries: Vec<(usize, &str, i64)> = Vec::with_capacity(projects.len());
    for (idx, project) in projects.iter().enumerate() {
        let dek = unwrap_dek_for_query(state, user, project)?;
        let hash = hmac_file_path_query_i64(&dek, path);
        deks.push(dek);
        if let Some(file_hash) = hash {
            query_entries.push((idx, &project.project_id, file_hash));
        }
    }
    if query_entries.is_empty() {
        return Ok(TeamQueryResponse::Hits { hits: Vec::new() });
    }

    let page_limit = (limit as i64).saturating_mul(2).clamp(50, 200);
    let mut tracker =
        crate::search_query::ProjectScanTracker::new(projects.len(), query_entries.len());
    let mut hits = Vec::new();

    'tiers: for tier in 0..2 {
        if tier == 1 && (hits.len() >= limit || !tracker.begin_reclaim()) {
            break;
        }
        tracker.set_phase(0);
        let mut cursor = tracker.initial_cursor_for_phase(0);
        loop {
            if hits.len() >= limit || tracker.exhausted_global() {
                break 'tiers;
            }
            let active_entries: Vec<(usize, &str, i64)> = query_entries
                .iter()
                .copied()
                .filter(|(idx, _, _)| tracker.is_project_active(*idx))
                .collect();
            if active_entries.is_empty() {
                break;
            }
            let candidates = find_file_history_candidates_multi(
                state,
                &active_entries,
                page_limit,
                cursor.as_ref(),
            )
            .await?;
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
                let (mut row_map, ev_chunks) = fetch_session_rows_and_chunks(
                    state,
                    &chunk,
                    FETCH_FILE_SESSIONS_SQL,
                    &["events"],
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
                    let enc_header: Vec<u8> = row.get(9);
                    let enc_events: Vec<u8> = row.get(10);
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
                    let ev_slice = ev_chunks
                        .get(&(
                            project.project_id.clone(),
                            cand.session_id.clone(),
                            "events".to_string(),
                        ))
                        .map_or(&[][..], Vec::as_slice);
                    let Ok((events, _)) = decrypt_verified_events(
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
                    let Some(matched_event) = events.iter().find(|ev| {
                        ev.target
                            .as_deref()
                            .is_some_and(|t| path_matches_segment_boundary(t, &norm_query))
                            || ev
                                .files
                                .iter()
                                .any(|f| path_matches_segment_boundary(f, &norm_query))
                    }) else {
                        continue;
                    };
                    hits.push(TeamHit {
                        session_id: cand.session_id.clone(),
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
                        event_kind: Some(matched_event.kind.clone()),
                        event_target: matched_event
                            .target
                            .clone()
                            .or_else(|| matched_event.files.first().cloned()),
                        event_seq: Some(matched_event.seq),
                        messages: Vec::new(),
                    });
                }
            }
            if exhausted {
                break;
            }
            cursor = last_cand.map(|c| crate::search_query::KeysetCursor {
                sort_ts_ms: c.sort_ts_ms,
                session_id: c.session_id,
                project_id: c.project_id,
            });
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

pub async fn retract_session(
    state: &Arc<AppState>,
    user: &AuthUser,
    projects: &[AccessibleProject],
    session_id: &str,
) -> Result<TeamQueryResponse, ApiError> {
    retract_session_and_forks(state, user, projects, session_id, None).await?;
    Ok(TeamQueryResponse::Hits { hits: Vec::new() })
}
