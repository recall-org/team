import type { components } from "./schema";

export type Schema = components["schemas"];

export type Role = Schema["Role"];
export type Visibility = Schema["Visibility"];
export type LineageConfidenceTier = Schema["LineageConfidenceTier"];
export type RetractOutcome = Schema["RetractOutcome"];
export type ApiErrorBody = Schema["ApiErrorBody"];
export type PiiPatternRule = Schema["PiiPatternRule"];

export type SessionUser = Schema["SessionUser"];
export type CreateBrowserSessionRequest = Schema["CreateBrowserSessionRequest"];
export type RedeemWebTicketRequest = Schema["RedeemWebTicketRequest"];
export type BrowserSessionResponse = Schema["BrowserSessionResponse"];
export type CurrentSessionResponse = Schema["CurrentSessionResponse"];
export type AuthSessionState = BrowserSessionResponse | CurrentSessionResponse;

export type ProjectSummary = Schema["ProjectSummary"];
export type DashboardProject = Schema["DashboardProject"];
export type PullRequestListItem = Schema["PullRequestListItem"];
export type SessionListItem = Schema["SessionListItem"];
export type DashboardResponse = Schema["DashboardResponse"];
export type ProjectDetailResponse = Schema["ProjectDetailResponse"];

export type PullRequestSummary = Schema["PullRequestSummary"];
export type CorrelatedSessionSummary = Schema["CorrelatedSessionSummary"];
export type PullRequestLineageResponse = Schema["PullRequestLineageResponse"];
export type CommitLineageResponse = Schema["CommitLineageResponse"];

export type TeamMessage = Schema["TeamMessage"];
export type SessionLinkedPullRequest = Schema["SessionLinkedPullRequest"];
export type SessionDetailResponse = Schema["SessionDetailResponse"];
export type RetractSessionResponse = Schema["RetractSessionResponse"];

export type TeamHit = Schema["TeamHit"];
export type TeamQueryRequest = Schema["TeamQueryRequest"];
export type TeamQueryResponse = Schema["TeamQueryResponse"];

export type AdminOverviewResponse = Schema["AdminOverviewResponse"];
export type CreateGroupRequest = Schema["CreateGroupRequest"];
export type CreateGroupResponse = Schema["CreateGroupResponse"];
export type AdminGroupSummary = Schema["AdminGroupSummary"];
export type AdminGroupsResponse = Schema["AdminGroupsResponse"];
export type AdminUserSummary = Schema["AdminUserSummary"];
export type AdminUsersResponse = Schema["AdminUsersResponse"];
export type AdminInviteSummary = Schema["AdminInviteSummary"];
export type AdminInvitesResponse = Schema["AdminInvitesResponse"];
export type InviteUserRequest = Schema["InviteUserRequest"];
export type InviteUserResponse = Schema["InviteUserResponse"];
export type RevokeUserRequest = Schema["RevokeUserRequest"];
export type RevokeUserResponse = Schema["RevokeUserResponse"];
export type FlushKeysRequest = Schema["FlushKeysRequest"];
export type FlushKeysResponse = Schema["FlushKeysResponse"];
export type SetProjectMemberRequest = Schema["SetProjectMemberRequest"];
export type TenantPiiResponse = Schema["TenantPiiResponse"];
export type SetTenantPiiRequest = Schema["SetTenantPiiRequest"];
export type TenantForgeStatusResponse = Schema["TenantForgeStatusResponse"];
export type SetTenantForgeRequest = Schema["SetTenantForgeRequest"];
export type SetTenantForgeResponse = Schema["SetTenantForgeResponse"];
export type ReadAuditEntry = Schema["ReadAuditEntry"];
export type AuditLogsResponse = Schema["AuditLogsResponse"];
export type DeleteRetractedRequest = Schema["DeleteRetractedRequest"];
