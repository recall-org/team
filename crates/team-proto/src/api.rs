use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::federation::TeamMessage;
use crate::retract::ActorRole;

pub const ZERO_CHAIN_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn advance_message_chain(mut chain: [u8; 32], messages: &[TeamMessage]) -> [u8; 32] {
    for msg in messages {
        let mut h = Sha256::new();
        h.update(b"recall-msg-chain/v1");
        h.update(chain);
        h.update(msg.seq.to_le_bytes());
        h.update((msg.role.len() as u64).to_le_bytes());
        h.update(msg.role.as_bytes());
        h.update((msg.content.len() as u64).to_le_bytes());
        h.update(msg.content.as_bytes());
        match msg.timestamp {
            Some(ts) => {
                h.update([1u8]);
                h.update(ts.to_le_bytes());
            }
            None => {
                h.update([0u8]);
                h.update(0i64.to_le_bytes());
            }
        }
        chain = h.finalize().into();
    }
    chain
}

pub fn advance_event_chain(mut chain: [u8; 32], events: &[IngestEventPayload]) -> [u8; 32] {
    for ev in events {
        let mut h = Sha256::new();
        h.update(b"recall-ev-chain/v1");
        h.update(chain);
        h.update(ev.seq.to_le_bytes());
        h.update((ev.kind.len() as u64).to_le_bytes());
        h.update(ev.kind.as_bytes());
        match &ev.target {
            Some(t) => {
                h.update([1u8]);
                h.update((t.len() as u64).to_le_bytes());
                h.update(t.as_bytes());
            }
            None => {
                h.update([0u8]);
            }
        }
        h.update((ev.files.len() as u64).to_le_bytes());
        for f in &ev.files {
            h.update((f.len() as u64).to_le_bytes());
            h.update(f.as_bytes());
        }
        chain = h.finalize().into();
    }
    chain
}

pub fn chain_to_hex(chain: [u8; 32]) -> String {
    hex::encode(chain)
}

pub fn hex_to_chain(raw: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(raw.trim()).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Guest,
    Developer,
    Maintainer,
    Owner,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Guest => "guest",
            Self::Developer => "developer",
            Self::Maintainer => "maintainer",
            Self::Owner => "owner",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "guest" => Some(Self::Guest),
            "developer" => Some(Self::Developer),
            "maintainer" => Some(Self::Maintainer),
            "owner" => Some(Self::Owner),
            _ => None,
        }
    }

    pub fn to_actor_role(self) -> Option<ActorRole> {
        match self {
            Self::Guest => None,
            Self::Developer => Some(ActorRole::Developer),
            Self::Maintainer => Some(ActorRole::Maintainer),
            Self::Owner => Some(ActorRole::Owner),
        }
    }

    pub fn can_ingest(self) -> bool {
        matches!(self, Self::Developer | Self::Maintainer | Self::Owner)
    }

    pub fn requires_read_audit(self) -> bool {
        matches!(self, Self::Guest | Self::Maintainer | Self::Owner)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Private,
    Internal,
}

impl Visibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Internal => "internal",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "private" => Some(Self::Private),
            "internal" => Some(Self::Internal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiPatternRule {
    pub name: String,
    pub regex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivateInviteRequest {
    pub invite_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivateInviteResponse {
    pub token: String,
    pub user_id: String,
    pub email: String,
    pub tenant_name: String,
    pub excluded_remotes: Vec<String>,
    pub pii_patterns: Vec<PiiPatternRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebTicketResponse {
    pub login_url: String,
    pub expires_at_ms: i64,
}

pub use crate::console_api::{
    AdminGroupSummary, AdminGroupsResponse, AdminInviteSummary, AdminInvitesResponse,
    AdminOverviewResponse, AdminUserSummary, AdminUsersResponse, BrowserSessionResponse,
    CreateBrowserSessionRequest, CurrentSessionResponse, DashboardProject, DashboardResponse,
    ProjectDetailResponse, PullRequestListItem, RedeemWebTicketRequest, RetractSessionResponse,
    SessionDetailResponse, SessionLinkedPullRequest, SessionListItem, SessionUser,
    TenantForgeStatusResponse, TenantPiiResponse,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSummary {
    pub project_id: String,
    pub group_prefix: String,
    pub slug: String,
    pub canonical_remote: String,
    pub aliases: Vec<String>,
    pub visibility: Visibility,
    pub effective_role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeResponse {
    pub user_id: String,
    pub email: String,
    #[serde(default)]
    pub tenant_id: String,
    pub tenant_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_role: Option<Role>,
    #[serde(default)]
    pub is_admin: bool,
    pub excluded_remotes: Vec<String>,
    pub pii_patterns: Vec<PiiPatternRule>,
    pub projects: Vec<ProjectSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnableProjectRequest {
    pub repo_remote: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Visibility>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnableProjectResponse {
    pub project: ProjectSummary,
    pub excluded_remotes: Vec<String>,
    pub pii_patterns: Vec<PiiPatternRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestEventPayload {
    pub seq: u32,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default)]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestSessionPayload {
    pub session_id: String,
    pub source: String,
    pub source_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_remote: Option<String>,
    pub started_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit: Option<String>,
    #[serde(default)]
    pub local_only: bool,
    #[serde(default)]
    pub is_merged_pr: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_badge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
    #[serde(default)]
    pub messages: Vec<TeamMessage>,
    #[serde(default)]
    pub events: Vec<IngestEventPayload>,
}

impl IngestSessionPayload {
    pub fn estimated_json_bytes(&self) -> usize {
        let mut size = 256
            + self.session_id.len()
            + self.source.len()
            + self.source_id.len()
            + self.title.len()
            + self.summary.as_ref().map_or(0, String::len)
            + self.repo_remote.as_ref().map_or(0, String::len)
            + self.git_branch.as_ref().map_or(0, String::len)
            + self.head_commit.as_ref().map_or(0, String::len);
        for msg in &self.messages {
            size = size.saturating_add(64 + msg.role.len() + msg.content.len());
        }
        for ev in &self.events {
            size = size.saturating_add(
                48 + ev.kind.len()
                    + ev.target.as_ref().map_or(0, String::len)
                    + ev.files.iter().map(|f| f.len() + 4).sum::<usize>(),
            );
        }
        size
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestBatchRequest {
    pub repo_remote: String,
    pub sessions: Vec<IngestSessionPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestBatchResponse {
    pub accepted: usize,
    pub skipped_retracted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestDeltaBase {
    pub base_message_count: usize,
    pub base_event_count: usize,
    pub base_msg_chain: String,
    pub base_ev_chain: String,
    pub expected_msg_chain: String,
    pub expected_ev_chain: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestReplaceBase {
    pub prev_message_count: usize,
    pub prev_event_count: usize,
    pub prev_msg_chain: String,
    pub prev_ev_chain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_revision: Option<u64>,
}

pub use crate::coalesce::coalesce_session_group;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestV2SessionEntry {
    pub session: IngestSessionPayload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<IngestDeltaBase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_base: Option<IngestReplaceBase>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestV2BatchRequest {
    pub repo_remote: String,
    pub entries: Vec<IngestV2SessionEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestV2BatchResponse {
    pub accepted: usize,
    pub skipped_retracted: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs_full_resync: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_retracted_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_stale_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_oversize_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub conflict_forks: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_fork_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multi_branch_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub session_revisions: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purge_repo_remote: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateGroupRequest {
    pub host_prefix: String,
    pub visibility: Visibility,
    #[serde(default)]
    pub maintainer_only_create: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateGroupResponse {
    pub group_id: String,
    pub host_prefix: String,
    pub visibility: Visibility,
    pub maintainer_only_create: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteUserRequest {
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_role: Option<Role>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_role: Option<Role>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_hours: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteUserResponse {
    pub invite_code: String,
    pub email: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeUserRequest {
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeUserResponse {
    pub email: String,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushKeysRequest {
    #[serde(default)]
    pub revoke_kms: bool,
    #[serde(default)]
    pub restore_kms: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushKeysResponse {
    pub flushed: bool,
    pub kms_revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetProjectMemberRequest {
    pub repo_remote: String,
    pub email: String,
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetTenantPiiRequest {
    pub pii_patterns: Vec<PiiPatternRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRetractedRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadAuditEntry {
    pub id: i64,
    pub project_id: String,
    pub canonical_remote: String,
    pub session_id: String,
    pub viewer_email: String,
    pub viewer_role: String,
    pub surface: String,
    pub viewed_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogsResponse {
    pub entries: Vec<ReadAuditEntry>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_before_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetTenantForgeRequest {
    pub webhook_secret: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetTenantForgeResponse {
    pub tenant_id: String,
    pub webhook_path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageConfidenceTier {
    PatchCorrelated,
    BranchAndFiles,
    ExactSha,
}

impl LineageConfidenceTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExactSha => "exact_sha",
            Self::BranchAndFiles => "branch_and_files",
            Self::PatchCorrelated => "patch_correlated",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ExactSha => "Exact SHA",
            Self::BranchAndFiles => "Branch + Files",
            Self::PatchCorrelated => "Patch-Correlated",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "exact_sha" => Self::ExactSha,
            "branch_and_files" => Self::BranchAndFiles,
            _ => Self::PatchCorrelated,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestSummary {
    pub project_id: String,
    pub repo_remote: String,
    pub pr_number: i64,
    pub title: String,
    pub state: String,
    pub head_branch: String,
    pub base_branch: String,
    pub head_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_commit_sha: Option<String>,
    pub is_default_branch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverts_pr_number: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by_pr: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_url: Option<String>,
    pub updated_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatedSessionSummary {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reply_excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_count: Option<usize>,
    pub confidence_tier: LineageConfidenceTier,
    pub confidence_score: i32,
    #[serde(default)]
    pub matched_signals: Vec<String>,
    #[serde(default)]
    pub matched_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_badge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,
    #[serde(default)]
    pub retracted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestLineageResponse {
    pub pull_request: PullRequestSummary,
    pub sessions: Vec<CorrelatedSessionSummary>,
    pub retracted_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitLineageResponse {
    pub commit_sha: String,
    pub pull_requests: Vec<PullRequestSummary>,
    pub sessions: Vec<CorrelatedSessionSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetractRequest {
    pub user_id: String,
    pub project_id: String,
    pub session_id: String,
    pub operation_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetractOutcome {
    Deleted,
    AnonymizedPendingMaintainer,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetractResponse {
    pub project_id: String,
    pub session_id: String,
    pub operation_id: String,
    pub outcome: RetractOutcome,
}
