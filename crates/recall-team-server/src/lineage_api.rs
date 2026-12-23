use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use team_proto::api::{
    CommitLineageResponse, CorrelatedSessionSummary, LineageConfidenceTier,
    PullRequestLineageResponse, PullRequestSummary,
};

use crate::crypto::{decrypt_blob, session_aad};
use crate::ingest::EncryptedHeader;
use crate::search::unwrap_dek_for_query;
use crate::state::{
    AccessibleProject, ApiError, AppState, AuthUser, authenticate, list_accessible_projects,
};
use crate::workspace_api::sanitize_external_url;

pub async fn get_pull_request_lineage(
    State(state): State<Arc<AppState>>,
    Path((project_id, pr_number)): Path<(String, i64)>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<PullRequestLineageResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let accessible = list_accessible_projects(&state, &user).await?;
    let Some(project) = accessible.iter().find(|p| p.project_id == project_id) else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "pull request not found",
        ));
    };
    let dek = unwrap_dek_for_query(&state, &user, project)?;
    let (pr_summary, sessions, retracted_count) =
        load_pr_lineage(&state, &user.tenant_id, project, pr_number, &dek).await?;
    Ok(Json(PullRequestLineageResponse {
        pull_request: pr_summary,
        sessions,
        retracted_count,
    }))
}

pub async fn get_commit_lineage(
    State(state): State<Arc<AppState>>,
    Path(commit_sha): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<CommitLineageResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let sha = validate_commit_sha(&commit_sha)?;
    let accessible = list_accessible_projects(&state, &user).await?;
    let resp = load_commit_lineage(&state, &user, &accessible, &sha).await?;
    Ok(Json(resp))
}

pub fn validate_commit_sha(input: &str) -> Result<String, ApiError> {
    let sha = input.trim().to_ascii_lowercase();
    if sha.len() < 7 || sha.len() > 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_commit_sha",
            "commit_sha must be 7 to 64 hexadecimal characters",
        ));
    }
    Ok(sha)
}

pub async fn load_pr_lineage(
    state: &AppState,
    tenant_id: &str,
    project: &AccessibleProject,
    pr_number: i64,
    dek: &[u8; 32],
) -> Result<(PullRequestSummary, Vec<CorrelatedSessionSummary>, usize), ApiError> {
    let (pr_row, rows) = {
        let db = state.db.get().await.map_err(ApiError::internal)?;
        let pr_row = db
            .query_opt(
                "SELECT pr_number, title, state, head_branch, base_branch, head_sha,
                        merge_commit_sha, is_default_branch, reverts_pr_number,
                        superseded_by_pr, html_url, updated_at_ms, merged_at_ms
                 FROM project_pull_requests
                 WHERE project_id = $1 AND pr_number = $2",
                &[&project.project_id, &pr_number],
            )
            .await
            .map_err(ApiError::internal)?;
        let Some(pr_row) = pr_row else {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "pull request not found",
            ));
        };
        let rows = db
            .query(
                "SELECT l.session_id, l.confidence_tier, l.confidence_score,
                        l.matched_signals, l.matched_files,
                        s.author_label, s.source, s.outcome_badge, s.web_url,
                        s.started_at, s.updated_at, s.retract_state, s.encrypted_header
                 FROM session_lineage_links l
                 JOIN sessions s ON s.project_id = l.project_id AND s.session_id = l.session_id
                 WHERE l.project_id = $1 AND l.pr_number = $2
                 ORDER BY l.confidence_score DESC, l.session_id ASC",
                &[&project.project_id, &pr_number],
            )
            .await
            .map_err(ApiError::internal)?;
        (pr_row, rows)
    };
    let pr_summary = PullRequestSummary {
        project_id: project.project_id.clone(),
        repo_remote: project.canonical_remote.clone(),
        pr_number: pr_row.get(0),
        title: pr_row.get(1),
        state: pr_row.get(2),
        head_branch: pr_row.get(3),
        base_branch: pr_row.get(4),
        head_sha: pr_row.get(5),
        merge_commit_sha: pr_row.get(6),
        is_default_branch: pr_row.get(7),
        reverts_pr_number: pr_row.get(8),
        superseded_by_pr: pr_row.get(9),
        html_url: sanitize_external_url(pr_row.get(10)),
        updated_at_ms: pr_row.get(11),
        merged_at_ms: pr_row.get(12),
    };

    let mut sessions = Vec::with_capacity(rows.len());
    let mut retracted_count = 0usize;
    for row in rows {
        let session_id: String = row.get(0);
        let tier_str: String = row.get(1);
        let retract_state: String = row.get(11);
        if retract_state != "active" {
            retracted_count += 1;
            sessions.push(CorrelatedSessionSummary {
                session_id,
                project_id: Some(project.project_id.clone()),
                author: None,
                source: row.get(6),
                title: None,
                excerpt: None,
                last_reply_excerpt: None,
                message_count: None,
                confidence_tier: LineageConfidenceTier::parse(&tier_str),
                confidence_score: row.get(2),
                matched_signals: Vec::new(),
                matched_files: Vec::new(),
                outcome_badge: None,
                web_url: None,
                started_at: None,
                updated_at: None,
                retracted: true,
            });
            continue;
        }
        let enc_header: Vec<u8> = row.get(12);
        let header: EncryptedHeader = serde_json::from_slice(
            &decrypt_blob(
                dek,
                &session_aad(tenant_id, &project.project_id, &session_id, "header"),
                &enc_header,
            )
            .map_err(ApiError::internal)?,
        )
        .map_err(ApiError::internal)?;
        sessions.push(CorrelatedSessionSummary {
            session_id,
            project_id: Some(project.project_id.clone()),
            author: row.get(5),
            source: row.get(6),
            title: Some(header.title),
            excerpt: header.excerpt,
            last_reply_excerpt: header.last_reply_excerpt,
            message_count: header.message_count,
            confidence_tier: LineageConfidenceTier::parse(&tier_str),
            confidence_score: row.get(2),
            matched_signals: row.get(3),
            matched_files: row.get(4),
            outcome_badge: row.get(7),
            web_url: row.get(8),
            started_at: Some(row.get(9)),
            updated_at: row.get(10),
            retracted: false,
        });
    }

    Ok((pr_summary, sessions, retracted_count))
}

pub async fn load_commit_lineage(
    state: &AppState,
    user: &AuthUser,
    accessible: &[AccessibleProject],
    sha_prefix: &str,
) -> Result<CommitLineageResponse, ApiError> {
    let mut pull_requests = Vec::new();
    let mut sessions = Vec::new();
    let mut seen_prs = BTreeSet::new();
    let mut seen_sessions = BTreeSet::new();

    for project in accessible {
        let dek = unwrap_dek_for_query(state, user, project)?;
        let pr_rows = {
            let db = state.db.get().await.map_err(ApiError::internal)?;
            db.query(
                "SELECT pr_number, title, state, head_branch, base_branch, head_sha,
                        merge_commit_sha, is_default_branch, reverts_pr_number,
                        superseded_by_pr, html_url, updated_at_ms, merged_at_ms
                 FROM project_pull_requests
                 WHERE project_id = $1
                   AND (LOWER(head_sha) LIKE $2 || '%' OR LOWER(COALESCE(merge_commit_sha, '')) LIKE $2 || '%')",
                &[&project.project_id, &sha_prefix],
            )
            .await
            .map_err(ApiError::internal)?
        };
        for row in pr_rows {
            let num: i64 = row.get(0);
            if seen_prs.insert((project.project_id.clone(), num)) {
                pull_requests.push(PullRequestSummary {
                    project_id: project.project_id.clone(),
                    repo_remote: project.canonical_remote.clone(),
                    pr_number: num,
                    title: row.get(1),
                    state: row.get(2),
                    head_branch: row.get(3),
                    base_branch: row.get(4),
                    head_sha: row.get(5),
                    merge_commit_sha: row.get(6),
                    is_default_branch: row.get(7),
                    reverts_pr_number: row.get(8),
                    superseded_by_pr: row.get(9),
                    html_url: sanitize_external_url(row.get(10)),
                    updated_at_ms: row.get(11),
                    merged_at_ms: row.get(12),
                });
            }
        }

        let session_rows = {
            let db = state.db.get().await.map_err(ApiError::internal)?;
            db.query(
                "SELECT cl.session_id, cl.confidence_tier, cl.confidence_score,
                        s.author_label, s.source, s.outcome_badge, s.web_url,
                        s.started_at, s.updated_at, s.retract_state, s.encrypted_header
                 FROM session_commit_links cl
                 JOIN sessions s ON s.project_id = cl.project_id AND s.session_id = cl.session_id
                 WHERE cl.project_id = $1 AND LOWER(cl.commit_sha) LIKE $2 || '%'
                 ORDER BY cl.confidence_score DESC, cl.session_id ASC",
                &[&project.project_id, &sha_prefix],
            )
            .await
            .map_err(ApiError::internal)?
        };
        for row in session_rows {
            let session_id: String = row.get(0);
            if !seen_sessions.insert((project.project_id.clone(), session_id.clone())) {
                continue;
            }
            let tier_str: String = row.get(1);
            let retract_state: String = row.get(9);
            if retract_state != "active" {
                sessions.push(CorrelatedSessionSummary {
                    session_id,
                    project_id: Some(project.project_id.clone()),
                    author: None,
                    source: row.get(4),
                    title: None,
                    excerpt: None,
                    last_reply_excerpt: None,
                    message_count: None,
                    confidence_tier: LineageConfidenceTier::parse(&tier_str),
                    confidence_score: row.get(2),
                    matched_signals: Vec::new(),
                    matched_files: Vec::new(),
                    outcome_badge: None,
                    web_url: None,
                    started_at: None,
                    updated_at: None,
                    retracted: true,
                });
                continue;
            }
            let enc_header: Vec<u8> = row.get(10);
            let header: EncryptedHeader = serde_json::from_slice(
                &decrypt_blob(
                    &dek,
                    &session_aad(&user.tenant_id, &project.project_id, &session_id, "header"),
                    &enc_header,
                )
                .map_err(ApiError::internal)?,
            )
            .map_err(ApiError::internal)?;
            sessions.push(CorrelatedSessionSummary {
                session_id,
                project_id: Some(project.project_id.clone()),
                author: row.get(3),
                source: row.get(4),
                title: Some(header.title),
                excerpt: header.excerpt,
                last_reply_excerpt: header.last_reply_excerpt,
                message_count: header.message_count,
                confidence_tier: LineageConfidenceTier::parse(&tier_str),
                confidence_score: row.get(2),
                matched_signals: vec!["commit_link".to_string()],
                matched_files: Vec::new(),
                outcome_badge: row.get(5),
                web_url: row.get(6),
                started_at: Some(row.get(7)),
                updated_at: row.get(8),
                retracted: false,
            });
        }
    }

    Ok(CommitLineageResponse {
        commit_sha: sha_prefix.to_string(),
        pull_requests,
        sessions,
    })
}
