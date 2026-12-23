use serde::{Deserialize, Serialize};

use crate::api::{
    LineageConfidenceTier, PiiPatternRule, ProjectSummary, RetractOutcome, Role, Visibility,
};
use crate::federation::TeamMessage;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionUser {
    pub user_id: String,
    pub email: String,
    pub tenant_id: String,
    pub tenant_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_role: Option<Role>,
    pub is_admin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateBrowserSessionRequest {
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemWebTicketRequest {
    pub ticket: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSessionResponse {
    pub user: SessionUser,
    pub csrf_token: String,
    pub is_admin: bool,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentSessionResponse {
    pub user: SessionUser,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
    pub is_admin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardProject {
    pub project_id: String,
    pub group_prefix: String,
    pub slug: String,
    pub canonical_remote: String,
    pub aliases: Vec<String>,
    pub visibility: Visibility,
    pub effective_role: Role,
    pub session_count: i64,
    pub pr_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestListItem {
    pub project_id: String,
    pub repo_remote: String,
    pub pr_number: i64,
    pub title: String,
    pub state: String,
    pub head_branch: String,
    pub base_branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by_pr: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_url: Option<String>,
    pub updated_at_ms: i64,
    pub linked_session_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionListItem {
    pub project_id: String,
    pub repo_remote: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    pub source: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    pub started_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_badge: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardResponse {
    pub projects: Vec<DashboardProject>,
    pub recent_pull_requests: Vec<PullRequestListItem>,
    pub recent_sessions: Vec<SessionListItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDetailResponse {
    pub project: ProjectSummary,
    pub pull_requests: Vec<PullRequestListItem>,
    pub sessions: Vec<SessionListItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLinkedPullRequest {
    pub pr_number: i64,
    pub title: String,
    pub confidence_tier: LineageConfidenceTier,
    pub confidence_score: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDetailResponse {
    pub project_id: String,
    pub repo_remote: String,
    pub session_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_badge: Option<String>,
    pub started_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,
    pub prompt_count: usize,
    pub reply_count: usize,
    pub messages: Vec<TeamMessage>,
    pub touched_files: Vec<String>,
    pub linked_pull_requests: Vec<SessionLinkedPullRequest>,
    pub can_retract: bool,
    pub retracted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetractSessionResponse {
    pub project_id: String,
    pub session_id: String,
    pub outcome: RetractOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminOverviewResponse {
    pub tenant_id: String,
    pub tenant_name: String,
    pub active_user_count: i64,
    pub total_user_count: i64,
    pub group_count: i64,
    pub project_count: i64,
    pub read_audit_count: i64,
    pub kms_revoked: bool,
    pub key_epoch: i64,
    pub webhook_configured: bool,
    pub pii_pattern_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGroupSummary {
    pub group_id: String,
    pub host_prefix: String,
    pub visibility: Visibility,
    pub maintainer_only_create: bool,
    pub created_at_ms: i64,
    pub project_count: i64,
    pub member_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGroupsResponse {
    pub groups: Vec<AdminGroupSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminUserSummary {
    pub id: String,
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_role: Option<Role>,
    pub is_admin: bool,
    pub active: bool,
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminUsersResponse {
    pub users: Vec<AdminUserSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInviteSummary {
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_role: Option<Role>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_role: Option<Role>,
    pub expires_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInvitesResponse {
    pub invites: Vec<AdminInviteSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantPiiResponse {
    pub pii_patterns: Vec<PiiPatternRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantForgeStatusResponse {
    pub tenant_id: String,
    pub configured: bool,
    pub tenant_webhook_path: String,
}
