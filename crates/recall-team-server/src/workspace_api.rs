use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use team_proto::api::{
    DashboardProject, DashboardResponse, ProjectDetailResponse, PullRequestListItem,
    SessionListItem,
};
use zeroize::Zeroizing;

use crate::crypto::{decrypt_blob, session_aad};
use crate::ingest::{EncryptedHeader, clean_preview_text};
use crate::lineage_score::to_epoch_ms;
use crate::search::unwrap_dek_for_query;
use crate::state::{AccessibleProject, ApiError, AppState, authenticate, list_accessible_projects};

pub fn sanitize_external_url(raw: Option<String>) -> Option<String> {
    raw.and_then(|u| {
        let trimmed = u.trim();
        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            Some(trimmed.to_string())
        } else {
            None
        }
    })
}

pub async fn get_dashboard(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<DashboardResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let projects = list_accessible_projects(&state, &user).await?;
    let project_ids: Vec<String> = projects.iter().map(|p| p.project_id.clone()).collect();
    let project_names: BTreeMap<String, String> = projects
        .iter()
        .map(|p| (p.project_id.clone(), p.canonical_remote.clone()))
        .collect();
    let project_by_id: BTreeMap<String, &AccessibleProject> =
        projects.iter().map(|p| (p.project_id.clone(), p)).collect();

    let (session_stats_rows, pr_stats_rows, pr_rows, recent_session_rows) = if project_ids
        .is_empty()
    {
        (Vec::new(), Vec::new(), Vec::new(), Vec::new())
    } else {
        let db = state.db.get().await.map_err(ApiError::internal)?;
        let s_stats = db
            .query(
                "SELECT p.project_id,
                        COALESCE((
                            SELECT SUM(ps.active_count)::BIGINT
                            FROM project_session_stats_shards ps
                            WHERE ps.project_id = p.project_id
                        ), 0)::BIGINT,
                        (
                            SELECT CASE
                                       WHEN COALESCE(s.updated_at, s.started_at) > 0
                                            AND COALESCE(s.updated_at, s.started_at) < 100000000000
                                       THEN COALESCE(s.updated_at, s.started_at) * 1000
                                       ELSE COALESCE(s.updated_at, s.started_at)
                                   END
                            FROM sessions s
                            WHERE s.project_id = p.project_id AND s.retract_state = 'active'
                            ORDER BY (CASE
                                          WHEN COALESCE(s.updated_at, s.started_at) > 0
                                               AND COALESCE(s.updated_at, s.started_at) < 100000000000
                                          THEN COALESCE(s.updated_at, s.started_at) * 1000
                                          ELSE COALESCE(s.updated_at, s.started_at)
                                      END) DESC
                            LIMIT 1
                        )
                 FROM UNNEST($1::TEXT[]) AS p(project_id)",
                &[&project_ids],
            )
            .await
            .map_err(ApiError::internal)?;
        let p_stats = db
            .query(
                "SELECT project_id, COUNT(*), MAX(updated_at_ms)
                 FROM project_pull_requests
                 WHERE project_id = ANY($1::TEXT[])
                 GROUP BY project_id",
                &[&project_ids],
            )
            .await
            .map_err(ApiError::internal)?;
        let prs = db
            .query(
                "SELECT p.project_id, p.pr_number, p.title, p.state, p.head_branch,
                        p.base_branch, p.superseded_by_pr, p.html_url, p.updated_at_ms,
                        (SELECT count(*) FROM session_lineage_links l
                         WHERE l.project_id = p.project_id AND l.pr_number = p.pr_number)
                 FROM project_pull_requests p
                 WHERE p.project_id = ANY($1::TEXT[])
                 ORDER BY p.updated_at_ms DESC LIMIT 25",
                &[&project_ids],
            )
            .await
            .map_err(ApiError::internal)?;
        let recent_sessions = db
            .query(
                "SELECT project_id, session_id, author_label, source, git_branch,
                        started_at, updated_at, outcome_badge, encrypted_header
                 FROM sessions
                 WHERE project_id = ANY($1::TEXT[]) AND retract_state = 'active'
                 ORDER BY COALESCE(updated_at, started_at) DESC LIMIT 15",
                &[&project_ids],
            )
            .await
            .map_err(ApiError::internal)?;
        (s_stats, p_stats, prs, recent_sessions)
    };

    let mut session_counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut pr_counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut last_activity: BTreeMap<String, i64> = BTreeMap::new();
    for r in session_stats_rows {
        let pid: String = r.get(0);
        let cnt: i64 = r.get(1);
        let max_ts: Option<i64> = r.get(2);
        session_counts.insert(pid.clone(), cnt);
        if let Some(ts) = max_ts {
            let ms = to_epoch_ms(ts);
            last_activity
                .entry(pid)
                .and_modify(|cur| *cur = (*cur).max(ms))
                .or_insert(ms);
        }
    }
    for r in pr_stats_rows {
        let pid: String = r.get(0);
        let cnt: i64 = r.get(1);
        let max_ms: Option<i64> = r.get(2);
        pr_counts.insert(pid.clone(), cnt);
        if let Some(ms) = max_ms {
            last_activity
                .entry(pid)
                .and_modify(|cur| *cur = (*cur).max(ms))
                .or_insert(ms);
        }
    }

    let dashboard_projects: Vec<DashboardProject> = projects
        .iter()
        .map(|p| DashboardProject {
            project_id: p.project_id.clone(),
            group_prefix: p.group_prefix.clone(),
            slug: p.slug.clone(),
            canonical_remote: p.canonical_remote.clone(),
            aliases: p.aliases.clone(),
            visibility: p.visibility,
            effective_role: p.effective_role,
            session_count: session_counts.get(&p.project_id).copied().unwrap_or(0),
            pr_count: pr_counts.get(&p.project_id).copied().unwrap_or(0),
            last_activity_ms: last_activity.get(&p.project_id).copied(),
        })
        .collect();

    let recent_pull_requests: Vec<PullRequestListItem> = pr_rows
        .into_iter()
        .map(|r| {
            let pid: String = r.get(0);
            let repo_remote = project_names.get(&pid).cloned().unwrap_or_default();
            PullRequestListItem {
                project_id: pid,
                repo_remote,
                pr_number: r.get(1),
                title: r.get(2),
                state: r.get(3),
                head_branch: r.get(4),
                base_branch: r.get(5),
                superseded_by_pr: r.get(6),
                html_url: sanitize_external_url(r.get(7)),
                updated_at_ms: r.get(8),
                linked_session_count: r.get(9),
            }
        })
        .collect();

    let mut dek_cache: BTreeMap<String, Zeroizing<[u8; 32]>> = BTreeMap::new();
    let mut recent_sessions = Vec::with_capacity(recent_session_rows.len());
    for r in recent_session_rows {
        let pid: String = r.get(0);
        let sid: String = r.get(1);
        let author: Option<String> = r.get(2);
        let source: String = r.get(3);
        let git_branch: Option<String> = r.get(4);
        let started_at: i64 = r.get(5);
        let updated_at: Option<i64> = r.get(6);
        let outcome_badge: Option<String> = r.get(7);
        let enc_header: Vec<u8> = r.get(8);
        let repo_remote = project_names.get(&pid).cloned().unwrap_or_default();
        let header = if let Some(project) = project_by_id.get(&pid) {
            if !dek_cache.contains_key(&pid)
                && let Ok(dek) = unwrap_dek_for_query(&state, &user, project)
            {
                dek_cache.insert(pid.clone(), dek);
            }
            dek_cache.get(&pid).and_then(|dek| {
                decrypt_blob(
                    dek,
                    &session_aad(&user.tenant_id, &pid, &sid, "header"),
                    &enc_header,
                )
                .ok()
                .and_then(|b| serde_json::from_slice::<EncryptedHeader>(&b).ok())
            })
        } else {
            None
        };
        let title = header
            .as_ref()
            .map(|h| h.title.clone())
            .unwrap_or_else(|| sid.clone());
        let excerpt = header
            .as_ref()
            .and_then(|h| h.excerpt.as_deref())
            .and_then(|ex| clean_preview_text(ex, 160));
        recent_sessions.push(SessionListItem {
            project_id: pid,
            repo_remote,
            session_id: sid,
            author,
            source,
            title,
            excerpt,
            git_branch,
            started_at,
            updated_at,
            outcome_badge,
        });
    }

    Ok(Json(DashboardResponse {
        projects: dashboard_projects,
        recent_pull_requests,
        recent_sessions,
    }))
}

pub async fn get_project_detail(
    State(state): State<Arc<AppState>>,
    Path(project_id): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<ProjectDetailResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let projects = list_accessible_projects(&state, &user).await?;
    let Some(project) = projects.iter().find(|p| p.project_id == project_id) else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "project not found",
        ));
    };
    let dek = unwrap_dek_for_query(&state, &user, project)?;
    let (pr_rows, session_rows) = {
        let db = state.db.get().await.map_err(ApiError::internal)?;
        let prs = db
            .query(
                "SELECT p.pr_number, p.title, p.state, p.head_branch, p.base_branch,
                        p.superseded_by_pr, p.html_url, p.updated_at_ms,
                        (SELECT count(*) FROM session_lineage_links l
                         WHERE l.project_id = p.project_id AND l.pr_number = p.pr_number)
                 FROM project_pull_requests p
                 WHERE p.project_id = $1
                 ORDER BY p.pr_number DESC LIMIT 50",
                &[&project.project_id],
            )
            .await
            .map_err(ApiError::internal)?;
        let sessions = db
            .query(
                "SELECT session_id, author_label, source, git_branch, started_at, updated_at,
                        outcome_badge, encrypted_header
                 FROM sessions
                 WHERE project_id = $1 AND retract_state = 'active'
                 ORDER BY COALESCE(updated_at, started_at) DESC LIMIT 50",
                &[&project.project_id],
            )
            .await
            .map_err(ApiError::internal)?;
        (prs, sessions)
    };

    let pull_requests: Vec<PullRequestListItem> = pr_rows
        .into_iter()
        .map(|r| PullRequestListItem {
            project_id: project.project_id.clone(),
            repo_remote: project.canonical_remote.clone(),
            pr_number: r.get(0),
            title: r.get(1),
            state: r.get(2),
            head_branch: r.get(3),
            base_branch: r.get(4),
            superseded_by_pr: r.get(5),
            html_url: sanitize_external_url(r.get(6)),
            updated_at_ms: r.get(7),
            linked_session_count: r.get(8),
        })
        .collect();

    let mut sessions = Vec::with_capacity(session_rows.len());
    for r in session_rows {
        let sid: String = r.get(0);
        let author: Option<String> = r.get(1);
        let source: String = r.get(2);
        let git_branch: Option<String> = r.get(3);
        let started_at: i64 = r.get(4);
        let updated_at: Option<i64> = r.get(5);
        let outcome_badge: Option<String> = r.get(6);
        let enc_header: Vec<u8> = r.get(7);
        let header = decrypt_blob(
            &dek,
            &session_aad(&user.tenant_id, &project.project_id, &sid, "header"),
            &enc_header,
        )
        .ok()
        .and_then(|b| serde_json::from_slice::<EncryptedHeader>(&b).ok());
        let title = header
            .as_ref()
            .map(|h| h.title.clone())
            .unwrap_or_else(|| sid.clone());
        let excerpt = header
            .as_ref()
            .and_then(|h| h.excerpt.as_deref())
            .and_then(|ex| clean_preview_text(ex, 160));
        sessions.push(SessionListItem {
            project_id: project.project_id.clone(),
            repo_remote: project.canonical_remote.clone(),
            session_id: sid,
            author,
            source,
            title,
            excerpt,
            git_branch,
            started_at,
            updated_at,
            outcome_badge,
        });
    }

    Ok(Json(ProjectDetailResponse {
        project: project.summary(),
        pull_requests,
        sessions,
    }))
}
