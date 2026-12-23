import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowRight,
  FolderGit2,
  GitCommitHorizontal,
  GitPullRequest,
  MessageSquareText,
  Search,
} from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import { useAuth } from "@/lib/auth";
import {
  cleanPreviewText,
  formatRelativeTime,
  formatUtcTimestamp,
  isValidCommitSha,
} from "@/lib/format";
import { Button } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Panel";
import {
  CodeChip,
  OutcomePill,
  PrStatePill,
  RolePill,
  StatusPill,
} from "@/components/ui/StatusPill";
import { EmptyState, ErrorBanner } from "@/components/ui/Feedback";
import { TableSkeleton } from "@/components/ui/Skeleton";
import { ExternalGithubLink } from "@/components/ExternalGithubLink";
import { SearchResultsPanel } from "@/components/SearchResultsPanel";

export function DashboardPage() {
  const { session, isAdmin } = useAuth();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const activeQuery = (searchParams.get("q") ?? "").trim();

  const [queryInput, setQueryInput] = useState(activeQuery);
  const [commitInput, setCommitInput] = useState("");
  const [commitError, setCommitError] = useState<string | null>(null);

  useEffect(() => {
    setQueryInput(activeQuery);
  }, [activeQuery]);

  const dashboardQuery = useQuery({
    queryKey: ["dashboard"],
    queryFn: () => api.getDashboard(),
  });

  const adminOverviewQuery = useQuery({
    queryKey: ["admin", "overview"],
    queryFn: () => api.getAdminOverview(),
    enabled: isAdmin,
  });

  const searchQuery = useQuery({
    queryKey: ["search", "global", activeQuery],
    queryFn: () => api.searchSessionsAndFiles(activeQuery, undefined, 25),
    enabled: activeQuery.length > 0,
  });

  const remoteToProjectId = useMemo(() => {
    const map = new Map<string, string>();
    for (const project of dashboardQuery.data?.projects ?? []) {
      map.set(project.canonical_remote, project.project_id);
    }
    return map;
  }, [dashboardQuery.data?.projects]);

  const projectNames = useMemo(() => {
    const map = new Map<string, string>();
    for (const project of dashboardQuery.data?.projects ?? []) {
      map.set(project.project_id, project.canonical_remote);
    }
    return map;
  }, [dashboardQuery.data?.projects]);

  const handleSearch = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = queryInput.trim();
    if (!trimmed) {
      setSearchParams({});
      return;
    }
    setSearchParams({ q: trimmed });
  };

  const handleCommitLookup = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = commitInput.trim();
    if (!isValidCommitSha(trimmed)) {
      setCommitError("Enter a commit hash with 7 to 64 hexadecimal characters.");
      return;
    }
    setCommitError(null);
    navigate(`/commits/${encodeURIComponent(trimmed)}`);
  };

  const projects = dashboardQuery.data?.projects ?? [];
  const pullRequests = dashboardQuery.data?.recent_pull_requests ?? [];
  const sessions = dashboardQuery.data?.recent_sessions ?? [];
  const hasNoGroups = isAdmin && adminOverviewQuery.data?.group_count === 0;
  const webhookUrl = session
    ? `${window.location.origin}/v1/webhooks/github/${session.user.tenant_id}`
    : undefined;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h1 className="m-0 text-[20px] font-semibold tracking-[-0.02em]">
          Workspace Dashboard
        </h1>
        {session && (
          <span
            className="text-[12.5px]"
            style={{ color: "var(--fg-muted)" }}
          >
            {session.user.tenant_name}
          </span>
        )}
      </div>

      <div className="grid gap-4 lg:grid-cols-[1.5fr_1fr]">
        <Panel
          title="Search Team Sessions"
          description="Search prompts, agent replies, branches, and edited file paths across repositories you can access."
        >
          <form onSubmit={handleSearch} className="flex flex-wrap gap-2 sm:flex-nowrap">
            <input
              type="text"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="Search text, file path, or branch name"
              className="console-input flex-1"
            />
            <Button type="submit" variant="primary">
              <Search size={14} />
              Search
            </Button>
            {activeQuery && (
              <Button
                variant="secondary"
                onClick={() => {
                  setQueryInput("");
                  setSearchParams({});
                }}
              >
                Clear
              </Button>
            )}
          </form>
        </Panel>

        <Panel
          title="Find by Commit"
          description="Find pull requests and AI sessions linked to a Git commit."
        >
          <form onSubmit={handleCommitLookup} className="space-y-1.5">
            <div className="flex gap-2">
              <input
                type="text"
                value={commitInput}
                onChange={(e) => {
                  setCommitInput(e.target.value);
                  if (commitError) {
                    setCommitError(null);
                  }
                }}
                placeholder="Commit hash (7 to 64 hex characters)"
                className="console-input font-mono-code flex-1"
              />
              <Button type="submit" variant="primary">
                <GitCommitHorizontal size={14} />
                Lookup
              </Button>
            </div>
            {commitError && (
              <p
                className="m-0 text-[12px]"
                style={{ color: "var(--status-danger-fg)" }}
              >
                {commitError}
              </p>
            )}
          </form>
        </Panel>
      </div>

      {activeQuery && (
        <>
          {searchQuery.isError ? (
            <ErrorBanner
              message={getErrorMessage(
                searchQuery.error,
                "Search failed. Try again.",
              )}
              onRetry={() => searchQuery.refetch()}
            />
          ) : (
            <SearchResultsPanel
              query={activeQuery}
              hits={searchQuery.data ?? []}
              isLoading={searchQuery.isLoading}
              remoteToProjectId={remoteToProjectId}
              showProject
              onClear={() => {
                setQueryInput("");
                setSearchParams({});
              }}
            />
          )}
        </>
      )}

      {dashboardQuery.isError && (
        <ErrorBanner
          message={getErrorMessage(
            dashboardQuery.error,
            "Failed to load workspace dashboard.",
          )}
          onRetry={() => dashboardQuery.refetch()}
        />
      )}

      <Panel
        title="Projects"
        count={dashboardQuery.isLoading ? undefined : projects.length}
        noPadding
      >
        {dashboardQuery.isLoading || (isAdmin && adminOverviewQuery.isLoading) ? (
          <TableSkeleton rows={4} cols={6} />
        ) : projects.length === 0 ? (
          hasNoGroups ? (
            <EmptyState
              icon={<FolderGit2 size={16} />}
              title="Set up your first repository group"
              description="Before developers can enable sync for a repository, an administrator must allow its repository prefix."
              action={
                <Link
                  to="/admin/groups"
                  className="inline-flex h-8 items-center gap-1.5 rounded-md px-3 text-[12.5px] font-medium no-underline hover:opacity-90"
                  style={{
                    backgroundColor: "var(--accent)",
                    color: "var(--accent-fg)",
                  }}
                >
                  <span>Create a group</span>
                  <ArrowRight size={13} />
                </Link>
              }
            />
          ) : (
            <EmptyState
              icon={<FolderGit2 size={16} />}
              title="No repositories synced yet"
              description="Run this command inside a Git repository to start syncing AI sessions."
              command="recall team enable"
            />
          )
        ) : (
          <div className="overflow-x-auto">
            <table className="console-table">
              <thead>
                <tr>
                  <th>Repository</th>
                  <th>Synced Sessions</th>
                  <th>Linked PRs</th>
                  <th>Last Activity</th>
                  <th>Visibility</th>
                  <th>Role</th>
                </tr>
              </thead>
              <tbody>
                {projects.map((project) => (
                  <tr key={project.project_id}>
                    <td className="whitespace-nowrap">
                      <Link
                        to={`/projects/${encodeURIComponent(project.project_id)}`}
                        className="font-mono-code text-[12.5px] font-medium hover:underline"
                        style={{ color: "var(--accent)" }}
                      >
                        {project.canonical_remote}
                      </Link>
                    </td>
                    <td className="tabular font-medium">
                      {project.session_count}
                    </td>
                    <td className="tabular font-medium">{project.pr_count}</td>
                    <td
                      className="tabular whitespace-nowrap text-[12.5px]"
                      style={{ color: "var(--fg-secondary)" }}
                      title={formatUtcTimestamp(project.last_activity_ms)}
                    >
                      {formatRelativeTime(project.last_activity_ms)}
                    </td>
                    <td>
                      <StatusPill tone="neutral">{project.visibility}</StatusPill>
                    </td>
                    <td>
                      <RolePill role={project.effective_role} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        title="Recent Pull Requests"
        count={dashboardQuery.isLoading ? undefined : pullRequests.length}
        noPadding
      >
        {dashboardQuery.isLoading ? (
          <TableSkeleton rows={5} cols={6} />
        ) : pullRequests.length === 0 ? (
          <EmptyState
            icon={<GitPullRequest size={16} />}
            title="No pull requests linked yet"
            description="Add this webhook endpoint in your GitHub repository configuration to link pull requests to synced sessions."
            command={webhookUrl}
            action={
              isAdmin ? (
                <Link
                  to="/admin/security"
                  className="inline-flex items-center gap-1 text-[12.5px] font-medium hover:underline"
                  style={{ color: "var(--accent)" }}
                >
                  <span>Configure webhook secret</span>
                  <ArrowRight size={13} />
                </Link>
              ) : undefined
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="console-table">
              <thead>
                <tr>
                  <th>Pull Request</th>
                  <th>Repository</th>
                  <th>Branch Flow</th>
                  <th>Sessions</th>
                  <th>Updated</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {pullRequests.map((pr) => {
                  const repo =
                    pr.repo_remote ?? projectNames.get(pr.project_id) ?? "";
                  return (
                    <tr key={`${pr.project_id}:${pr.pr_number}`}>
                      <td className="max-w-md">
                        <div className="flex flex-wrap items-center gap-2">
                          <Link
                            to={`/projects/${encodeURIComponent(pr.project_id)}/pulls/${pr.pr_number}`}
                            className="font-medium hover:underline"
                            style={{ color: "var(--accent)" }}
                          >
                            <span className="tabular">#{pr.pr_number}</span>{" "}
                            {pr.title}
                          </Link>
                          <ExternalGithubLink url={pr.html_url} />
                        </div>
                      </td>
                      <td className="whitespace-nowrap">
                        <Link
                          to={`/projects/${encodeURIComponent(pr.project_id)}`}
                          className="font-mono-code text-[12px] hover:underline"
                          style={{ color: "var(--fg-secondary)" }}
                        >
                          {repo}
                        </Link>
                      </td>
                      <td className="whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5 text-[12px]">
                          <CodeChip>{pr.head_branch}</CodeChip>
                          <span style={{ color: "var(--fg-muted)" }}>→</span>
                          <CodeChip muted>{pr.base_branch}</CodeChip>
                        </span>
                      </td>
                      <td className="tabular font-medium">
                        {pr.linked_session_count ?? 0}
                      </td>
                      <td
                        className="tabular whitespace-nowrap text-[12.5px]"
                        style={{ color: "var(--fg-secondary)" }}
                        title={formatUtcTimestamp(pr.updated_at_ms)}
                      >
                        {formatRelativeTime(pr.updated_at_ms)}
                      </td>
                      <td className="whitespace-nowrap">
                        <PrStatePill
                          state={pr.state}
                          supersededByPr={pr.superseded_by_pr}
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        title="Recent Team Sessions"
        count={dashboardQuery.isLoading ? undefined : sessions.length}
        noPadding
      >
        {dashboardQuery.isLoading ? (
          <TableSkeleton rows={5} cols={7} />
        ) : sessions.length === 0 ? (
          projects.length === 0 ? (
            <EmptyState
              icon={<MessageSquareText size={16} />}
              title="No sessions synced yet"
              description="Sessions appear here after a repository syncs."
            />
          ) : (
            <EmptyState
              icon={<MessageSquareText size={16} />}
              title="No sessions synced yet"
              description="Run this command inside a Git repository to upload AI coding sessions."
              command="recall team sync"
            />
          )
        ) : (
          <div className="overflow-x-auto">
            <table className="console-table">
              <thead>
                <tr>
                  <th>Session</th>
                  <th>Project</th>
                  <th>Author</th>
                  <th>Agent</th>
                  <th>Branch</th>
                  <th>Updated</th>
                  <th>Outcome</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => {
                  const repo =
                    s.repo_remote ?? projectNames.get(s.project_id) ?? "";
                  const preview = cleanPreviewText(s.excerpt, 140);
                  const ts = s.updated_at ?? s.started_at;
                  return (
                    <tr key={`${s.project_id}:${s.session_id}`}>
                      <td className="max-w-md">
                        <Link
                          to={`/sessions/${encodeURIComponent(s.project_id)}/${encodeURIComponent(s.session_id)}`}
                          className="font-medium hover:underline"
                          style={{ color: "var(--accent)" }}
                        >
                          {s.title ?? s.session_id}
                        </Link>
                        {preview && (
                          <p
                            className="m-0 mt-1 text-[12.5px] leading-snug"
                            style={{ color: "var(--fg-secondary)" }}
                          >
                            {preview}
                          </p>
                        )}
                      </td>
                      <td className="whitespace-nowrap">
                        <Link
                          to={`/projects/${encodeURIComponent(s.project_id)}`}
                          className="font-mono-code text-[12px] hover:underline"
                          style={{ color: "var(--fg-secondary)" }}
                        >
                          {repo}
                        </Link>
                      </td>
                      <td className="whitespace-nowrap">
                        {s.author ?? "unknown"}
                      </td>
                      <td className="whitespace-nowrap">
                        <CodeChip>{s.source}</CodeChip>
                      </td>
                      <td className="whitespace-nowrap">
                        {s.git_branch ? (
                          <CodeChip muted>{s.git_branch}</CodeChip>
                        ) : (
                          <span style={{ color: "var(--fg-muted)" }}>-</span>
                        )}
                      </td>
                      <td
                        className="tabular whitespace-nowrap text-[12.5px]"
                        style={{ color: "var(--fg-secondary)" }}
                        title={formatUtcTimestamp(ts)}
                      >
                        {formatRelativeTime(ts)}
                      </td>
                      <td className="whitespace-nowrap">
                        <OutcomePill badge={s.outcome_badge} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
