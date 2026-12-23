use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use team_proto::api::{
    LineageConfidenceTier, RetractOutcome, RetractSessionResponse, Role, SessionDetailResponse,
    SessionLinkedPullRequest,
};
use tokio_postgres::IsolationLevel;

use crate::crypto::{decrypt_blob, now_ms, session_aad};
use crate::ingest::{EncryptedHeader, collect_event_paths};
use crate::search::unwrap_dek_for_query;
use crate::session_chunks::{
    decrypt_verified_events, decrypt_verified_messages, load_chunks_for_single,
};
use crate::session_retract::retract_session_and_forks;
use crate::state::{ApiError, AppState, authenticate, list_accessible_projects};

pub async fn get_session_detail(
    State(state): State<Arc<AppState>>,
    Path((project_id, session_id)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<SessionDetailResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let projects = list_accessible_projects(&state, &user).await?;
    let Some(project) = projects.iter().find(|p| p.project_id == project_id) else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "session not found",
        ));
    };

    let (row, msg_chunks, ev_chunks) = {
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
                "SELECT author_user_id, author_label, source, git_branch, head_commit,
                        outcome_badge, retract_state, encrypted_header, encrypted_messages,
                        encrypted_events, started_at, updated_at
                 FROM sessions
                 WHERE project_id = $1 AND session_id = $2",
                &[&project.project_id, &session_id],
            )
            .await
            .map_err(ApiError::internal)?;
        let (mc, ec) = if row
            .as_ref()
            .is_some_and(|r| r.get::<_, String>(6) == "active")
        {
            let mc = load_chunks_for_single(&tx, &project.project_id, &session_id, "messages")
                .await
                .map_err(ApiError::internal)?;
            let ec = load_chunks_for_single(&tx, &project.project_id, &session_id, "events")
                .await
                .map_err(ApiError::internal)?;
            (mc, ec)
        } else {
            (Vec::new(), Vec::new())
        };
        tx.commit().await.map_err(ApiError::internal)?;
        (row, mc, ec)
    };
    let Some(row) = row else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "session not found",
        ));
    };
    let retract_state: String = row.get(6);
    if retract_state != "active" {
        return Err(ApiError::new(
            StatusCode::GONE,
            "session_retracted",
            "Session has been retracted by its author or maintainer.",
        ));
    }

    let author_user_id: Option<String> = row.get(0);
    let author_label: Option<String> = row.get(1);
    let source: String = row.get(2);
    let git_branch: Option<String> = row.get(3);
    let head_commit: Option<String> = row.get(4);
    let outcome_badge: Option<String> = row.get(5);
    let enc_header: Vec<u8> = row.get(7);
    let enc_messages: Vec<u8> = row.get(8);
    let enc_events: Vec<u8> = row.get(9);
    let started_at: i64 = row.get(10);
    let updated_at: Option<i64> = row.get(11);

    let dek = unwrap_dek_for_query(&state, &user, project)?;
    let header: EncryptedHeader = serde_json::from_slice(
        &decrypt_blob(
            &dek,
            &session_aad(&user.tenant_id, &project.project_id, &session_id, "header"),
            &enc_header,
        )
        .map_err(ApiError::internal)?,
    )
    .map_err(ApiError::internal)?;
    let (messages, _) = decrypt_verified_messages(
        &dek,
        &user.tenant_id,
        &project.project_id,
        &session_id,
        &header,
        &enc_messages,
        &msg_chunks,
    )
    .map_err(ApiError::internal)?;
    let (events, _) = decrypt_verified_events(
        &dek,
        &user.tenant_id,
        &project.project_id,
        &session_id,
        &header,
        &enc_events,
        &ev_chunks,
    )
    .map_err(ApiError::internal)?;

    let is_author = author_user_id.as_deref() == Some(user.user_id.as_str());
    if !is_author || project.effective_role.requires_read_audit() {
        let db = state.db.get().await.map_err(ApiError::internal)?;
        db.execute(
            "INSERT INTO read_audit_logs (
                tenant_id, project_id, session_id, viewer_user_id,
                viewer_email, viewer_role, surface, viewed_at_ms
             ) VALUES ($1, $2, $3, $4, $5, $6, 'web_viewer', $7)",
            &[
                &user.tenant_id,
                &project.project_id,
                &session_id,
                &user.user_id,
                &user.email,
                &project.effective_role.as_str(),
                &now_ms(),
            ],
        )
        .await
        .map_err(ApiError::internal)?;
    }

    let pr_link_rows = {
        let db = state.db.get().await.map_err(ApiError::internal)?;
        db.query(
            "SELECT l.pr_number, l.confidence_tier, l.confidence_score, p.title
             FROM session_lineage_links l
             JOIN project_pull_requests p ON p.project_id = l.project_id AND p.pr_number = l.pr_number
             WHERE l.project_id = $1 AND l.session_id = $2
             ORDER BY l.confidence_score DESC",
            &[&project.project_id, &session_id],
        )
        .await
        .map_err(ApiError::internal)?
    };
    let linked_pull_requests: Vec<SessionLinkedPullRequest> = pr_link_rows
        .into_iter()
        .map(|r| {
            let tier: String = r.get(1);
            SessionLinkedPullRequest {
                pr_number: r.get(0),
                title: r.get(3),
                confidence_tier: LineageConfidenceTier::parse(&tier),
                confidence_score: r.get(2),
            }
        })
        .collect();

    let prompt_count = messages
        .iter()
        .filter(|m| m.role.eq_ignore_ascii_case("user"))
        .count();
    let reply_count = messages
        .iter()
        .filter(|m| m.role.eq_ignore_ascii_case("assistant"))
        .count();
    let touched_files = collect_event_paths(&events);
    let can_retract = is_author || matches!(project.effective_role, Role::Maintainer | Role::Owner);

    Ok(Json(SessionDetailResponse {
        project_id: project.project_id.clone(),
        repo_remote: project.canonical_remote.clone(),
        session_id,
        title: header.title,
        author: author_label,
        source,
        git_branch,
        head_commit,
        outcome_badge,
        started_at,
        updated_at,
        prompt_count,
        reply_count,
        messages,
        touched_files,
        linked_pull_requests,
        can_retract,
        retracted: false,
    }))
}

pub async fn retract_project_session(
    State(state): State<Arc<AppState>>,
    Path((project_id, session_id)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Result<Json<RetractSessionResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    let accessible = list_accessible_projects(&state, &user).await?;
    let scoped: Vec<_> = accessible
        .into_iter()
        .filter(|p| p.project_id == project_id)
        .collect();
    if scoped.is_empty() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "session not found",
        ));
    }
    let outcome = retract_session_and_forks(&state, &user, &scoped, &session_id, None).await?;
    if outcome == RetractOutcome::NotFound {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "session not found",
        ));
    }
    Ok(Json(RetractSessionResponse {
        project_id,
        session_id,
        outcome,
    }))
}
