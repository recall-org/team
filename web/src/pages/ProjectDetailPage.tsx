import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, GitPullRequest, MessageSquareText, Search } from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import { useAuth } from "@/lib/auth";
import {
  cleanPreviewText,
  formatRelativeTime,
  formatUtcTimestamp,
} from "@/lib/format";
import { Breadcrumbs } from "@/components/ui/Breadcrumbs";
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

export function ProjectDetailPage() {
  const { projectId = "" } = useParams();
  const { session, isAdmin } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const activeQuery = (searchParams.get("q") ?? "").trim();
  const [queryInput, setQueryInput] = useState(activeQuery);

  useEffect(() => {
    setQueryInput(activeQuery);
  }, [activeQuery]);

  const projectQuery = useQuery({
    queryKey: ["project", projectId],
    queryFn: () => api.getProject(projectId),
    enabled: projectId.length > 0,
  });

  const project = projectQuery.data?.project;

  const searchQuery = useQuery({
    queryKey: ["search", "project", projectId, activeQuery],
    queryFn: () =>
      api.searchSessionsAndFiles(activeQuery, project?.canonical_remote, 25),
    enabled: Boolean(project && activeQuery.length > 0),
  });

  const remoteToProjectId = useMemo(() => {
    const map = new Map<string, string>();
    if (project) {
      map.set(project.canonical_remote, project.project_id);
    }
    return map;
  }, [project]);

  const handleSearch = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = queryInput.trim();
    if (!trimmed) {
      setSearchParams({});
      return;
    }
    setSearchParams({ q: trimmed });
  };

  if (projectQuery.isError) {
    return (
      <div className="space-y-4">
        <Breadcrumbs items={[{ label: "Dashboard", to: "/" }, { label: "Project" }]} />
        <ErrorBanner
          message={getErrorMessage(
            projectQuery.error,
            "The project failed to load.",
          )}
          onRetry={() => projectQuery.refetch()}
        />
      </div>
    );
  }

  const pullRequests = projectQuery.data?.pull_requests ?? [];
  const sessions = projectQuery.data?.sessions ?? [];

  return (
    <div className="space-y-5">
      <Panel>
        <Breadcrumbs
          items={[
            { label: "Dashboard", to: "/" },
            { label: project?.canonical_remote ?? projectId, mono: true },
          ]}
        />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h1 className="font-mono-code m-0 text-[18px] font-semibold tracking-[-0.01em]">
            {project?.canonical_remote ?? "Loading project..."}
          </h1>
          {project && (
            <div className="flex items-center gap-2">
              <StatusPill tone="neutral">{project.visibility}</StatusPill>
              <RolePill role={project.effective_role} />
            </div>
          )}
        </div>

        <form onSubmit={handleSearch} className="mt-4 flex flex-wrap gap-2 sm:flex-nowrap">
          <input
            type="text"
            value={queryInput}
            onChange={(e) => setQueryInput(e.target.value)}
            placeholder="Search sessions and files in this repository..."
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

      {activeQuery && (
        <>
          {searchQuery.isError ? (
            <ErrorBanner
              message={getErrorMessage(searchQuery.error, "Project search failed.")}
              onRetry={() => searchQuery.refetch()}
            />
          ) : (
            <SearchResultsPanel
              query={activeQuery}
              hits={searchQuery.data ?? []}
              isLoading={searchQuery.isLoading}
              remoteToProjectId={remoteToProjectId}
              showProject={false}
              onClear={() => {
                setQueryInput("");
                setSearchParams({});
              }}
            />
          )}
        </>
      )}

      <Panel
        title="Pull Requests"
        count={projectQuery.isLoading ? undefined : pullRequests.length}
        noPadding
      >
        {projectQuery.isLoading ? (
          <TableSkeleton rows={5} cols={5} />
        ) : pullRequests.length === 0 ? (
          <EmptyState
            icon={<GitPullRequest size={16} />}
            title="No pull requests linked yet"
            description="Add this webhook URL in GitHub to link pull requests to synced sessions."
            command={
              session
                ? `${window.location.origin}/v1/webhooks/github/${session.user.tenant_id}`
                : undefined
            }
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
                  <th>Branch Flow</th>
                  <th>Status</th>
                  <th>Linked Sessions</th>
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {pullRequests.map((pr) => (
                  <tr key={pr.pr_number}>
                    <td className="max-w-lg">
                      <div className="flex flex-wrap items-center gap-2">
                        <Link
                          to={`/projects/${encodeURIComponent(projectId)}/pulls/${pr.pr_number}`}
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
                      <span className="inline-flex items-center gap-1.5 text-[12px]">
                        <CodeChip>{pr.head_branch}</CodeChip>
                        <span style={{ color: "var(--fg-muted)" }}>→</span>
                        <CodeChip muted>{pr.base_branch}</CodeChip>
                      </span>
                    </td>
                    <td className="whitespace-nowrap">
                      <PrStatePill
                        state={pr.state}
                        supersededByPr={pr.superseded_by_pr}
                      />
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
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        title="Sessions"
        count={projectQuery.isLoading ? undefined : sessions.length}
        noPadding
      >
        {projectQuery.isLoading ? (
          <TableSkeleton rows={5} cols={6} />
        ) : sessions.length === 0 ? (
          <EmptyState
            icon={<MessageSquareText size={16} />}
            title="No sessions synced yet"
            description="Run recall team sync inside this repository to upload AI coding sessions."
            command="recall team sync"
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="console-table">
              <thead>
                <tr>
                  <th>Session</th>
                  <th>Author</th>
                  <th>Agent</th>
                  <th>Branch</th>
                  <th>Updated</th>
                  <th>Outcome</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => {
                  const preview = cleanPreviewText(s.excerpt, 160);
                  const ts = s.updated_at ?? s.started_at;
                  return (
                    <tr key={s.session_id}>
                      <td className="max-w-lg">
                        <Link
                          to={`/sessions/${encodeURIComponent(projectId)}/${encodeURIComponent(s.session_id)}`}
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
