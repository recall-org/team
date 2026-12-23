import { apiRequest, setCsrfToken } from "./http";
import type {
  AdminGroupSummary,
  AdminGroupsResponse,
  AdminInviteSummary,
  AdminInvitesResponse,
  AdminOverviewResponse,
  AdminUserSummary,
  AdminUsersResponse,
  AuditLogsResponse,
  BrowserSessionResponse,
  CommitLineageResponse,
  CreateBrowserSessionRequest,
  CreateGroupRequest,
  CreateGroupResponse,
  CurrentSessionResponse,
  DashboardResponse,
  DeleteRetractedRequest,
  FlushKeysRequest,
  FlushKeysResponse,
  InviteUserRequest,
  InviteUserResponse,
  PiiPatternRule,
  ProjectDetailResponse,
  PullRequestLineageResponse,
  RedeemWebTicketRequest,
  RetractSessionResponse,
  RevokeUserRequest,
  RevokeUserResponse,
  SessionDetailResponse,
  SetProjectMemberRequest,
  SetTenantForgeRequest,
  SetTenantForgeResponse,
  SetTenantPiiRequest,
  TeamHit,
  TeamQueryRequest,
  TeamQueryResponse,
  TenantForgeStatusResponse,
  TenantPiiResponse,
} from "./types";

function extractHits(res: TeamQueryResponse): TeamHit[] {
  if ("hits" in res) {
    return res.hits;
  }
  return [];
}

export const api = {
  async getSession(): Promise<CurrentSessionResponse> {
    const res = await apiRequest<CurrentSessionResponse>("/v1/auth/session");
    setCsrfToken(res.csrf_token);
    return res;
  },

  async loginWithToken(token: string): Promise<BrowserSessionResponse> {
    const body: CreateBrowserSessionRequest = { token };
    const res = await apiRequest<BrowserSessionResponse>("/v1/auth/session", {
      method: "POST",
      body,
    });
    setCsrfToken(res.csrf_token);
    return res;
  },

  async loginWithTicket(ticket: string): Promise<BrowserSessionResponse> {
    const body: RedeemWebTicketRequest = { ticket };
    const res = await apiRequest<BrowserSessionResponse>(
      "/v1/auth/session/ticket",
      {
        method: "POST",
        body,
      },
    );
    setCsrfToken(res.csrf_token);
    return res;
  },

  async logout(): Promise<void> {
    try {
      await apiRequest<void>("/v1/auth/session", { method: "DELETE" });
    } finally {
      setCsrfToken(null);
    }
  },

  getDashboard(): Promise<DashboardResponse> {
    return apiRequest<DashboardResponse>("/v1/dashboard");
  },

  getProject(projectId: string): Promise<ProjectDetailResponse> {
    return apiRequest<ProjectDetailResponse>(
      `/v1/projects/${encodeURIComponent(projectId)}`,
    );
  },

  getPullRequestLineage(
    projectId: string,
    prNumber: number,
  ): Promise<PullRequestLineageResponse> {
    return apiRequest<PullRequestLineageResponse>(
      `/v1/projects/${encodeURIComponent(projectId)}/pulls/${prNumber}/lineage`,
    );
  },

  getCommitLineage(commitSha: string): Promise<CommitLineageResponse> {
    return apiRequest<CommitLineageResponse>(
      `/v1/commits/${encodeURIComponent(commitSha)}/lineage`,
    );
  },

  getSessionDetail(
    projectId: string,
    sessionId: string,
  ): Promise<SessionDetailResponse> {
    return apiRequest<SessionDetailResponse>(
      `/v1/projects/${encodeURIComponent(projectId)}/sessions/${encodeURIComponent(sessionId)}`,
    );
  },

  retractSession(
    projectId: string,
    sessionId: string,
  ): Promise<RetractSessionResponse> {
    return apiRequest<RetractSessionResponse>(
      `/v1/projects/${encodeURIComponent(projectId)}/sessions/${encodeURIComponent(sessionId)}/retract`,
      { method: "POST" },
    );
  },

  queryTeam(body: TeamQueryRequest): Promise<TeamQueryResponse> {
    return apiRequest<TeamQueryResponse>("/v1/query", {
      method: "POST",
      body,
    });
  },

  async searchSessionsAndFiles(
    query: string,
    repoRemote?: string,
    limit = 25,
  ): Promise<TeamHit[]> {
    const trimmed = query.trim();
    if (!trimmed) {
      return [];
    }
    const [sessionRes, fileRes] = await Promise.all([
      api.queryTeam({
        operation: "search_sessions",
        query: trimmed,
        repo_remote: repoRemote,
        limit,
      }),
      api.queryTeam({
        operation: "file_history",
        path: trimmed,
        repo_remote: repoRemote,
        limit,
      }),
    ]);

    const combined: TeamHit[] = [];
    const seen = new Set<string>();
    for (const hit of [...extractHits(sessionRes), ...extractHits(fileRes)]) {
      const key = `${hit.repo_remote ?? ""}:${hit.session_id}`;
      if (!seen.has(key)) {
        seen.add(key);
        combined.push(hit);
        if (combined.length >= limit) {
          break;
        }
      }
    }
    return combined;
  },

  getAdminOverview(): Promise<AdminOverviewResponse> {
    return apiRequest<AdminOverviewResponse>("/v1/admin/overview");
  },

  async getAdminGroups(): Promise<AdminGroupSummary[]> {
    const res = await apiRequest<AdminGroupsResponse>("/v1/admin/groups");
    return res.groups;
  },

  createAdminGroup(body: CreateGroupRequest): Promise<CreateGroupResponse> {
    return apiRequest<CreateGroupResponse>("/v1/admin/groups", {
      method: "POST",
      body,
    });
  },

  setProjectMember(body: SetProjectMemberRequest): Promise<void> {
    return apiRequest<void>("/v1/admin/projects/members", {
      method: "POST",
      body,
    });
  },

  async getAdminUsers(): Promise<AdminUserSummary[]> {
    const res = await apiRequest<AdminUsersResponse>("/v1/admin/users");
    return res.users;
  },

  async getAdminInvites(): Promise<AdminInviteSummary[]> {
    const res = await apiRequest<AdminInvitesResponse>("/v1/admin/invites");
    return res.invites;
  },

  createAdminInvite(body: InviteUserRequest): Promise<InviteUserResponse> {
    return apiRequest<InviteUserResponse>("/v1/admin/invites", {
      method: "POST",
      body,
    });
  },

  revokeAdminUser(email: string): Promise<RevokeUserResponse> {
    const body: RevokeUserRequest = { email };
    return apiRequest<RevokeUserResponse>("/v1/admin/users/revoke", {
      method: "POST",
      body,
    });
  },

  flushKeys(body: FlushKeysRequest): Promise<FlushKeysResponse> {
    return apiRequest<FlushKeysResponse>("/v1/admin/flush-keys", {
      method: "POST",
      body,
    });
  },

  getAdminTenantPii(): Promise<TenantPiiResponse> {
    return apiRequest<TenantPiiResponse>("/v1/admin/tenant/pii");
  },

  setAdminTenantPii(piiPatterns: PiiPatternRule[]): Promise<void> {
    const body: SetTenantPiiRequest = { pii_patterns: piiPatterns };
    return apiRequest<void>("/v1/admin/tenant/pii", {
      method: "POST",
      body,
    });
  },

  getAdminTenantForge(): Promise<TenantForgeStatusResponse> {
    return apiRequest<TenantForgeStatusResponse>("/v1/admin/tenant/forge");
  },

  setAdminTenantForge(webhookSecret: string): Promise<SetTenantForgeResponse> {
    const body: SetTenantForgeRequest = { webhook_secret: webhookSecret };
    return apiRequest<SetTenantForgeResponse>("/v1/admin/tenant/forge", {
      method: "POST",
      body,
    });
  },

  deleteRetracted(sessionId: string): Promise<void> {
    const body: DeleteRetractedRequest = { session_id: sessionId };
    return apiRequest<void>("/v1/admin/retracted/delete", {
      method: "POST",
      body,
    });
  },

  getAuditLogs(params: {
    limit?: number;
    before_id?: number | null;
  }): Promise<AuditLogsResponse> {
    const search = new URLSearchParams();
    if (params.limit != null) {
      search.set("limit", String(params.limit));
    }
    if (params.before_id != null) {
      search.set("before_id", String(params.before_id));
    }
    const qs = search.toString();
    return apiRequest<AuditLogsResponse>(
      `/v1/admin/audit-logs${qs ? `?${qs}` : ""}`,
    );
  },
};
