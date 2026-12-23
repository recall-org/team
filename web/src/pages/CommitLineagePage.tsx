import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, GitPullRequest, MessageSquareText } from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import {
  cleanPreviewText,
  formatConfidenceTier,
  formatTimestamp,
  humanSignalLabel,
} from "@/lib/format";
import { Breadcrumbs } from "@/components/ui/Breadcrumbs";
import { CopyButton } from "@/components/ui/CopyButton";
import { Panel } from "@/components/ui/Panel";
import {
  CodeChip,
  OutcomePill,
  PrStatePill,
  StatusPill,
} from "@/components/ui/StatusPill";
import { EmptyState, ErrorBanner } from "@/components/ui/Feedback";
import { SkeletonBlock } from "@/components/ui/Skeleton";
import { ExternalGithubLink } from "@/components/ExternalGithubLink";

export function CommitLineagePage() {
  const { commitSha = "" } = useParams();

  const lineageQuery = useQuery({
    queryKey: ["commit-lineage", commitSha],
    queryFn: () => api.getCommitLineage(commitSha),
    enabled: commitSha.length > 0,
  });

  if (lineageQuery.isError) {
    return (
      <div className="space-y-4">
        <Breadcrumbs
          items={[
            { label: "Dashboard", to: "/" },
            { label: "Commit Lookup", to: "/commits" },
            { label: commitSha, mono: true },
          ]}
        />
        <ErrorBanner
          message={getErrorMessage(
            lineageQuery.error,
            "Commit details failed to load.",
          )}
          onRetry={() => lineageQuery.refetch()}
        />
      </div>
    );
  }

  if (lineageQuery.isLoading || !lineageQuery.data) {
    return (
      <div className="space-y-4">
        <Panel>
          <SkeletonBlock className="mb-3 h-4 w-48" />
          <SkeletonBlock className="h-6 w-80" />
        </Panel>
        <Panel title="Linked Pull Requests">
          <SkeletonBlock className="h-16 w-full" />
        </Panel>
        <Panel title="Linked AI Sessions">
          <SkeletonBlock className="h-24 w-full" />
        </Panel>
      </div>
    );
  }

  const { commit_sha, pull_requests, sessions } = lineageQuery.data;

  return (
    <div className="space-y-5">
      <Panel>
        <Breadcrumbs
          items={[
            { label: "Dashboard", to: "/" },
            { label: "Commit Lookup", to: "/commits" },
            { label: "Commit Lineage" },
          ]}
        />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h1 className="m-0 flex flex-wrap items-center gap-2 text-[18px] font-semibold">
            <span>Commit</span>
            <code className="font-mono-code text-[16px]">{commit_sha}</code>
          </h1>
          <CopyButton value={commit_sha} label="Copy hash" />
        </div>
      </Panel>

      <Panel title="Linked Pull Requests" count={pull_requests.length}>
        {pull_requests.length === 0 ? (
          <EmptyState
            icon={<GitPullRequest size={16} />}
            title="No matching pull requests found"
            description="Results include only repositories that you can access."
          />
        ) : (
          <div className="space-y-2.5">
            {pull_requests.map((pr) => (
              <div
                key={`${pr.project_id}:${pr.pr_number}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3.5 py-2.5"
                style={{
                  backgroundColor: "var(--bg-subtle)",
                  borderColor: "var(--border)",
                }}
              >
                <div className="flex flex-wrap items-center gap-2 text-[13px]">
                  <Link
                    to={`/projects/${encodeURIComponent(pr.project_id)}/pulls/${pr.pr_number}`}
                    className="font-medium hover:underline"
                    style={{ color: "var(--accent)" }}
                  >
                    PR #{pr.pr_number}: {pr.title}
                  </Link>
                  <ExternalGithubLink url={pr.html_url} />
                  <CodeChip muted>{pr.repo_remote}</CodeChip>
                  <span className="inline-flex items-center gap-1 text-[12px]">
                    <CodeChip>{pr.head_branch}</CodeChip>
                    <span style={{ color: "var(--fg-muted)" }}>→</span>
                    <CodeChip muted>{pr.base_branch}</CodeChip>
                  </span>
                </div>
                <PrStatePill
                  state={pr.state}
                  supersededByPr={pr.superseded_by_pr}
                />
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel title="Linked AI Sessions" count={sessions.length}>
        {sessions.length === 0 ? (
          <EmptyState
            icon={<MessageSquareText size={16} />}
            title="No matching AI sessions found"
            description="Sessions linked to this commit or its pull requests appear here."
          />
        ) : (
          <div className="space-y-3">
            {sessions.map((s) => {
              if (s.retracted) {
                return (
                  <div
                    key={s.session_id}
                    className="rounded-md border px-4 py-3"
                    style={{
                      backgroundColor: "var(--bg-subtle)",
                      borderColor: "var(--border)",
                    }}
                  >
                    <StatusPill tone="danger">Session removed (retracted)</StatusPill>
                  </div>
                );
              }
              const sessionUrl = s.project_id
                ? `/sessions/${encodeURIComponent(s.project_id)}/${encodeURIComponent(s.session_id)}`
                : null;
              const preview = cleanPreviewText(s.excerpt, 220);

              return (
                <article
                  key={s.session_id}
                  className="rounded-md border p-4"
                  style={{
                    backgroundColor: "var(--bg-subtle)",
                    borderColor: "var(--border)",
                  }}
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <h3 className="m-0 text-[15px] font-semibold">
                      {sessionUrl ? (
                        <Link
                          to={sessionUrl}
                          className="hover:underline"
                          style={{ color: "var(--accent)" }}
                        >
                          {s.title ?? s.session_id}
                        </Link>
                      ) : (
                        s.title ?? s.session_id
                      )}
                    </h3>
                    {sessionUrl && (
                      <Link
                        to={sessionUrl}
                        className="inline-flex h-8 items-center gap-1 rounded-md border px-2.5 text-[12.5px] font-medium no-underline hover:opacity-85"
                        style={{
                          backgroundColor: "var(--bg-surface)",
                          borderColor: "var(--border-strong)",
                          color: "var(--fg-primary)",
                        }}
                      >
                        <span>Open transcript</span>
                        <ArrowRight size={13} />
                      </Link>
                    )}
                  </div>

                  <div
                    className="mt-2 flex flex-wrap items-center gap-2 text-[12.5px]"
                    style={{ color: "var(--fg-secondary)" }}
                  >
                    <StatusPill tone="open">
                      <span className="tabular">
                        {formatConfidenceTier(s.confidence_tier)} ({s.confidence_score}%)
                      </span>
                    </StatusPill>
                    <OutcomePill badge={s.outcome_badge} />
                    <span>Author: {s.author ?? "unknown"}</span>
                    <CodeChip>{s.source}</CodeChip>
                    {(s.updated_at ?? s.started_at) != null && (
                      <span className="tabular">
                        {formatTimestamp(s.updated_at ?? s.started_at)}
                      </span>
                    )}
                    {s.matched_signals.map((sig) => (
                      <span
                        key={sig}
                        className="rounded border px-2 py-0.5 text-[11.5px]"
                        style={{
                          backgroundColor: "var(--bg-surface)",
                          borderColor: "var(--border)",
                          color: "var(--fg-secondary)",
                        }}
                      >
                        {humanSignalLabel(sig)}
                      </span>
                    ))}
                  </div>

                  {preview && (
                    <p
                      className="m-0 mt-2.5 text-[13px] leading-relaxed"
                      style={{ color: "var(--fg-secondary)" }}
                    >
                      {preview}
                    </p>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </Panel>
    </div>
  );
}
