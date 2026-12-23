use super::*;
use crate::state::{authenticate, list_accessible_projects};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, Method},
};
use sha2::{Digest, Sha256};
use team_proto::api::{RetractRequest, RetractResponse};

pub(crate) async fn retract_upload(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    Json(request): Json<RetractRequest>,
) -> Result<Json<RetractResponse>, ApiError> {
    let user = authenticate(&state, &method, &headers).await?;
    if user.user_id != request.user_id {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "destination_mismatch",
            "Retraction account changed.",
        ));
    }
    if request.operation_id.trim().is_empty() || request.session_id.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "A session ID and operation ID are required.",
        ));
    }
    let projects = list_accessible_projects(&state, &user).await?;
    let project = projects
        .iter()
        .find(|p| p.project_id == request.project_id && p.effective_role.to_actor_role().is_some())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Cannot retract sessions in this project.",
            )
        })?;
    let outcome = retract_session_and_forks(
        &state,
        &user,
        std::slice::from_ref(project),
        &request.session_id,
        Some(&request.operation_id),
    )
    .await?;
    Ok(Json(RetractResponse {
        operation_id: request.operation_id,
        project_id: request.project_id,
        session_id: request.session_id,
        outcome,
    }))
}

pub(crate) fn target_key(project_id: &str, user_id: &str, session_id: &str) -> Vec<u8> {
    Sha256::digest(format!("target\0{project_id}\0{user_id}\0{session_id}")).to_vec()
}

pub(super) struct Receipt {
    operation: Vec<u8>,
    target: Vec<u8>,
}

impl Receipt {
    pub(super) fn new(project_id: &str, user_id: &str, session_id: &str, op: &str) -> Self {
        Self {
            operation: Sha256::digest(format!("operation\0{project_id}\0{user_id}\0{op}")).to_vec(),
            target: target_key(project_id, user_id, session_id),
        }
    }

    pub(super) async fn prior_outcome(
        &self,
        tx: &tokio_postgres::Transaction<'_>,
        project_id: &str,
    ) -> Result<Option<RetractOutcome>, ApiError> {
        let row = tx
            .query_opt(
                "SELECT outcome_json FROM retraction_receipts
                 WHERE project_id = $1 AND target_key = $2 LIMIT 1",
                &[&project_id, &self.target],
            )
            .await
            .map_err(ApiError::internal)?;
        row.map(|r| serde_json::from_str(r.get(0)).map_err(ApiError::internal))
            .transpose()
    }

    pub(super) async fn save(
        &self,
        tx: &tokio_postgres::Transaction<'_>,
        project_id: &str,
        outcome: RetractOutcome,
    ) -> Result<(), ApiError> {
        let json = serde_json::to_string(&outcome).map_err(ApiError::internal)?;
        let inserted = tx
            .execute(
                "INSERT INTO retraction_receipts (project_id, operation_key, target_key, outcome_json)
                 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
                &[&project_id, &self.operation, &self.target, &json],
            )
            .await
            .map_err(ApiError::internal)?;
        if inserted == 0
            && tx
                .query_opt(
                    "SELECT 1 FROM retraction_receipts
                     WHERE project_id = $1 AND operation_key = $2 AND target_key = $3",
                    &[&project_id, &self.operation, &self.target],
                )
                .await
                .map_err(ApiError::internal)?
                .is_none()
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "operation_conflict",
                "This operation belongs to a different session.",
            ));
        }
        Ok(())
    }
}
