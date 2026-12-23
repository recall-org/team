import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, ArrowRight, GitCommitHorizontal, Link2 } from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import {
  cleanPreviewText,
  formatConfidenceTier,
  formatTimestamp,
  humanSignalLabel,
  shortSha,
} from "@/lib/format";
import { Breadcrumbs } from "@/components/ui/Breadcrumbs";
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

export function PullRequestLineagePage() {
  const { projectId = "", prNumber = "" } = useParams();
  const numericPr = Number.parseInt(prNumber, 10);

  const lineageQuery = useQuery({
    queryKey: ["pr-lineage", projectId, numericPr],
    queryFn: () => api.getPullRequestLineage(projectId, numericPr),
    enabled: projectId.length > 0 && Number.isFinite(numericPr),
  });

  if (lineageQuery.isError) {
    return (
      <div className="space-y-4">
        <Breadcrumbs
          items={[
            { label: "Dashboard", to: "/" },
            { label: projectId, to: `/projects/${encodeURIComponent(projectId)}`, mono: true },
            { label: `PR #${prNumber}` },
          ]}
        />
        <ErrorBanner
          message={getErrorMessage(
            lineageQuery.error,
            "Pull request details failed to load.",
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
          <SkeletonBlock className="mb-3 h-4 w-56" />
          <SkeletonBlock className="mb-2 h-6 w-96" />
          <SkeletonBlock className="h-4 w-80" />
        </Panel>
        <Panel title="Linked AI Sessions">
          <div className="space-y-3">
            <SkeletonBlock className="h-24 w-full" />
            <SkeletonBlock className="h-24 w-full" />
          </div>
        </Panel>
      </div>
    );
  }

  const { pull_request: pr, sessions, retracted_count } = lineageQuery.data;

  return (
    <div className="space-y-5">
      <Panel>
        <Breadcrumbs
          items={[
            { label: "Dashboard", to: "/" },
            {
              label: pr.repo_remote,
              to: `/projects/${encodeURIComponent(pr.project_id)}`,
              mono: true,
            },
            { label: `PR #${pr.pr_number}` },
          ]}
        />

        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="m-0 text-[20px] font-semibold tracking-[-0.02em]">
            <span className="tabular">PR #{pr.pr_number}:</span> {pr.title}
          </h1>
          <ExternalGithubLink url={pr.html_url} />
        </div>

        <div
          className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-[12.5px]"
          style={{ color: "var(--fg-secondary)" }}
        >
          <PrStatePill
            state={pr.state}
            supersededByPr={pr.superseded_by_pr}
          />
          <span className="inline-flex items-center gap-1.5">
            <CodeChip>{pr.head_branch}</CodeChip>
            <span style={{ color: "var(--fg-muted)" }}>→</span>
            <CodeChip muted>{pr.base_branch}</CodeChip>
          </span>
          {pr.merge_commit_sha && (
            <span className="inline-flex items-center gap-1.5">
              <GitCommitHorizontal size={13} style={{ color: "var(--fg-muted)" }} />
              <span>Merge commit:</span>
              <Link
                to={`/commits/${encodeURIComponent(pr.merge_commit_sha)}`}
                className="font-mono-code hover:underline"
                style={{ color: "var(--accent)" }}
              >
                {shortSha(pr.merge_commit_sha)}
              </Link>
            </span>
          )}
          <span className="tabular">Updated: {formatTimestamp(pr.updated_at_ms)}</span>
          {pr.merged_at_ms && (
            <span className="tabular">Merged: {formatTimestamp(pr.merged_at_ms)}</span>
          )}
        </div>
      </Panel>

      {pr.superseded_by_pr != null && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-lg border px-4 py-3 text-[13px]"
          style={{
            backgroundColor: "var(--status-warn-bg)",
            borderColor: "var(--status-warn-border)",
            color: "var(--status-warn-fg)",
          }}
        >
          <AlertTriangle size={16} className="mt-0.5 shrink-0" />
          <div>
            {pr.superseded_by_pr > 0 ? (
              <>
                Replaced by{" "}
                <Link
                  to={`/projects/${encodeURIComponent(pr.project_id)}/pulls/${pr.superseded_by_pr}`}
                  className="font-semibold underline"
                  style={{ color: "var(--status-warn-fg)" }}
                >
                  PR #{pr.superseded_by_pr}
                </Link>
                . Use this pull request as historical context only.
              </>
            ) : (
              "Reverted on the default branch. Use this pull request as historical context only."
            )}
          </div>
        </div>
      )}

      <Panel
        title="Linked AI Sessions"
        count={sessions.length + (retracted_count > 0 && sessions.every((s) => !s.retracted) ? retracted_count : 0)}
      >
        {sessions.length === 0 && retracted_count === 0 ? (
          <EmptyState
            icon={<Link2 size={16} />}
            title="No linked AI sessions found"
            description="No synced sessions matched the commits, branch, or changed files in this pull request."
          />
        ) : (
          <div className="space-y-4">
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
              const targetProjectId = s.project_id ?? pr.project_id;
              const sessionUrl = `/sessions/${encodeURIComponent(targetProjectId)}/${encodeURIComponent(s.session_id)}`;
              const asked = cleanPreviewText(s.excerpt, 280);
              const outcome = cleanPreviewText(s.last_reply_excerpt, 280);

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
                      <Link
                        to={sessionUrl}
                        className="hover:underline"
                        style={{ color: "var(--accent)" }}
                      >
                        {s.title ?? s.session_id}
                      </Link>
                    </h3>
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
                    {s.message_count != null && (
                      <span className="tabular">{s.message_count} turns</span>
                    )}
                    {(s.updated_at ?? s.started_at) != null && (
                      <span className="tabular">
                        {formatTimestamp(s.updated_at ?? s.started_at)}
                      </span>
                    )}
                  </div>

                  {s.matched_signals.length > 0 && (
                    <div
                      className="mt-2.5 flex flex-wrap items-center gap-1.5 text-[12px]"
                      style={{ color: "var(--fg-muted)" }}
                    >
                      <span>Matched by:</span>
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
                  )}

                  {(asked || outcome) && (
                    <div className="mt-3 grid gap-3 md:grid-cols-2">
                      {asked && (
                        <div
                          className="rounded-md border p-3"
                          style={{
                            backgroundColor: "var(--bg-surface)",
                            borderColor: "var(--border)",
                          }}
                        >
                          <div
                            className="mb-1 text-[11px] font-semibold uppercase tracking-[0.04em]"
                            style={{ color: "var(--fg-muted)" }}
                          >
                            Initial Prompt
                          </div>
                          <p
                            className="m-0 text-[13px] leading-relaxed break-words"
                            style={{ color: "var(--fg-primary)" }}
                          >
                            {asked}
                          </p>
                        </div>
                      )}
                      {outcome && (
                        <div
                          className="rounded-md border p-3"
                          style={{
                            backgroundColor: "var(--bg-surface)",
                            borderColor: "var(--border)",
                          }}
                        >
                          <div
                            className="mb-1 text-[11px] font-semibold uppercase tracking-[0.04em]"
                            style={{ color: "var(--fg-muted)" }}
                          >
                            Final Reply
                          </div>
                          <p
                            className="m-0 text-[13px] leading-relaxed break-words"
                            style={{ color: "var(--fg-primary)" }}
                          >
                            {outcome}
                          </p>
                        </div>
                      )}
                    </div>
                  )}

                  {s.matched_files.length > 0 && (
                    <div
                      className="mt-3 flex flex-wrap items-center gap-1.5 text-[12px]"
                      style={{ color: "var(--fg-muted)" }}
                    >
                      <span>Shared files:</span>
                      {s.matched_files.map((file) => (
                        <CodeChip key={file}>{file}</CodeChip>
                      ))}
                    </div>
                  )}
                </article>
              );
            })}

            {retracted_count > 0 && sessions.every((s) => !s.retracted) && (
              <div
                className="rounded-md border px-4 py-3"
                style={{
                  backgroundColor: "var(--bg-subtle)",
                  borderColor: "var(--border)",
                }}
              >
                <StatusPill tone="danger">
                  <span className="tabular">{retracted_count}</span> retracted session
                  {retracted_count === 1 ? "" : "s"}
                </StatusPill>
              </div>
            )}
          </div>
        )}
      </Panel>
    </div>
  );
}
