import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowDown,
  GitBranch,
  GitCommitHorizontal,
  Trash2,
} from "lucide-react";
import { api } from "@/api/client";
import { ApiClientError, getErrorMessage } from "@/api/http";
import {
  formatConfidenceTier,
  formatTimestamp,
  shortSha,
} from "@/lib/format";
import { Breadcrumbs } from "@/components/ui/Breadcrumbs";
import { Button } from "@/components/ui/Button";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { Panel } from "@/components/ui/Panel";
import { CodeChip, OutcomePill, StatusPill } from "@/components/ui/StatusPill";
import { ErrorBanner } from "@/components/ui/Feedback";
import { SkeletonBlock } from "@/components/ui/Skeleton";

export function SessionDetailPage() {
  const { projectId = "", sessionId = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [confirmRetract, setConfirmRetract] = useState(false);

  const sessionQuery = useQuery({
    queryKey: ["session-detail", projectId, sessionId],
    queryFn: () => api.getSessionDetail(projectId, sessionId),
    enabled: projectId.length > 0 && sessionId.length > 0,
    retry: (failureCount, err) => {
      if (err instanceof ApiClientError && (err.status === 410 || err.status === 404)) {
        return false;
      }
      return failureCount < 1;
    },
  });

  const retractMutation = useMutation({
    mutationFn: () => api.retractSession(projectId, sessionId),
    onSuccess: async () => {
      setConfirmRetract(false);
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      await queryClient.invalidateQueries({ queryKey: ["project", projectId] });
      await queryClient.invalidateQueries({
        queryKey: ["session-detail", projectId, sessionId],
      });
      navigate(`/projects/${encodeURIComponent(projectId)}`, { replace: true });
    },
  });

  const isGone =
    (sessionQuery.isError &&
      sessionQuery.error instanceof ApiClientError &&
      sessionQuery.error.status === 410) ||
    sessionQuery.data?.retracted === true;

  if (isGone) {
    return (
      <div className="space-y-4">
        <Breadcrumbs
          items={[
            { label: "Dashboard", to: "/" },
            {
              label: projectId,
              to: `/projects/${encodeURIComponent(projectId)}`,
              mono: true,
            },
            { label: "Session unavailable" },
          ]}
        />
        <Panel>
          <div className="space-y-3">
            <StatusPill tone="danger">Retracted</StatusPill>
            <h1 className="m-0 text-[18px] font-semibold">
              Session unavailable
            </h1>
            <p
              className="m-0 max-w-xl text-[13.5px]"
              style={{ color: "var(--fg-secondary)" }}
            >
              This session was retracted and removed from team search and pull
              request links.
            </p>
            <div className="pt-1">
              <Link
                to={`/projects/${encodeURIComponent(projectId)}`}
                className="text-[13px] font-medium hover:underline"
                style={{ color: "var(--accent)" }}
              >
                Return to project
              </Link>
            </div>
          </div>
        </Panel>
      </div>
    );
  }

  if (sessionQuery.isError) {
    return (
      <div className="space-y-4">
        <Breadcrumbs
          items={[
            { label: "Dashboard", to: "/" },
            {
              label: projectId,
              to: `/projects/${encodeURIComponent(projectId)}`,
              mono: true,
            },
            { label: sessionId, mono: true },
          ]}
        />
        <ErrorBanner
          message={getErrorMessage(
            sessionQuery.error,
            "The session transcript failed to load.",
          )}
          onRetry={() => sessionQuery.refetch()}
        />
      </div>
    );
  }

  if (sessionQuery.isLoading || !sessionQuery.data) {
    return (
      <div className="space-y-4">
        <Panel>
          <SkeletonBlock className="mb-3 h-4 w-56" />
          <SkeletonBlock className="mb-2 h-6 w-96" />
          <SkeletonBlock className="h-4 w-80" />
        </Panel>
        <Panel title="Transcript">
          <div className="space-y-3">
            <SkeletonBlock className="h-24 w-full" />
            <SkeletonBlock className="h-32 w-full" />
          </div>
        </Panel>
      </div>
    );
  }

  const detail = sessionQuery.data;
  const promptCount = detail.prompt_count;
  const replyCount = detail.reply_count;

  let finalAnchorIdx = -1;
  for (let i = detail.messages.length - 1; i >= 0; i -= 1) {
    if (detail.messages[i].role.toLowerCase() === "assistant") {
      finalAnchorIdx = i;
      break;
    }
  }
  if (finalAnchorIdx === -1 && detail.messages.length > 0) {
    finalAnchorIdx = detail.messages.length - 1;
  }

  return (
    <div className="space-y-5">
      <Panel>
        <Breadcrumbs
          items={[
            { label: "Dashboard", to: "/" },
            {
              label: detail.repo_remote ?? detail.project_id,
              to: `/projects/${encodeURIComponent(detail.project_id)}`,
              mono: true,
            },
            { label: detail.session_id, mono: true },
          ]}
        />

        <div className="flex flex-wrap items-start justify-between gap-3">
          <h1 className="m-0 text-[20px] font-semibold tracking-[-0.02em]">
            {detail.title}
          </h1>
          {detail.can_retract && (
            <Button
              variant="danger"
              size="sm"
              onClick={() => setConfirmRetract(true)}
            >
              <Trash2 size={13} />
              Retract session
            </Button>
          )}
        </div>

        <div
          className="mt-3 flex flex-wrap items-center gap-x-3.5 gap-y-2 text-[12.5px]"
          style={{ color: "var(--fg-secondary)" }}
        >
          <OutcomePill badge={detail.outcome_badge} />
          <span>Author: {detail.author ?? "unknown"}</span>
          <CodeChip>{detail.source}</CodeChip>
          {detail.git_branch && (
            <span className="inline-flex items-center gap-1">
              <GitBranch size={13} style={{ color: "var(--fg-muted)" }} />
              <CodeChip muted>{detail.git_branch}</CodeChip>
            </span>
          )}
          {detail.head_commit && (
            <span className="inline-flex items-center gap-1">
              <GitCommitHorizontal size={13} style={{ color: "var(--fg-muted)" }} />
              <span>HEAD:</span>
              <Link
                to={`/commits/${encodeURIComponent(detail.head_commit)}`}
                className="font-mono-code hover:underline"
                style={{ color: "var(--accent)" }}
              >
                {shortSha(detail.head_commit)}
              </Link>
            </span>
          )}
        </div>

        <div
          className="tabular mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px]"
          style={{ color: "var(--fg-muted)" }}
        >
          <span>Started: {formatTimestamp(detail.started_at)}</span>
          <span>Updated: {formatTimestamp(detail.updated_at ?? detail.started_at)}</span>
          <span>
            Turns: {detail.messages.length} ({promptCount} prompts, {replyCount} replies)
          </span>
        </div>
      </Panel>

      {detail.linked_pull_requests.length > 0 && (
        <Panel
          title="Linked Pull Requests"
          count={detail.linked_pull_requests.length}
        >
          <div className="space-y-2">
            {detail.linked_pull_requests.map((pr) => (
              <div
                key={pr.pr_number}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-[13px]"
                style={{
                  backgroundColor: "var(--bg-subtle)",
                  borderColor: "var(--border)",
                }}
              >
                <Link
                  to={`/projects/${encodeURIComponent(detail.project_id)}/pulls/${pr.pr_number}`}
                  className="font-medium hover:underline"
                  style={{ color: "var(--accent)" }}
                >
                  PR #{pr.pr_number}: {pr.title}
                </Link>
                <StatusPill tone="open">
                  <span className="tabular">
                    {formatConfidenceTier(pr.confidence_tier)} ({pr.confidence_score}%)
                  </span>
                </StatusPill>
              </div>
            ))}
          </div>
        </Panel>
      )}

      {detail.touched_files.length > 0 && (
        <Panel title="Changed Files" count={detail.touched_files.length}>
          <div className="flex flex-wrap gap-1.5">
            {detail.touched_files.map((file) => (
              <CodeChip key={file}>{file}</CodeChip>
            ))}
          </div>
        </Panel>
      )}

      <Panel
        title="Transcript"
        count={detail.messages.length}
        action={
          detail.messages.length > 4 ? (
            <a
              href="#final-reply"
              className="inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-[12.5px] font-medium no-underline hover:opacity-85"
              style={{
                backgroundColor: "var(--bg-surface)",
                borderColor: "var(--border-strong)",
                color: "var(--fg-primary)",
              }}
            >
              <ArrowDown size={13} />
              <span>Jump to final reply</span>
            </a>
          ) : undefined
        }
      >
        <div className="space-y-3">
          {detail.messages.map((msg, idx) => {
            const roleLower = msg.role.toLowerCase();
            const isUser = roleLower === "user";
            const isAssistant = roleLower === "assistant";
            const label = isUser
              ? `Prompt #${msg.seq}`
              : isAssistant
                ? `Agent #${msg.seq}`
                : `${msg.role} #${msg.seq}`;
            return (
              <div
                key={`${msg.seq}-${idx}`}
                id={idx === finalAnchorIdx ? "final-reply" : undefined}
                className="rounded-md border p-3.5"
                style={{
                  backgroundColor: isUser
                    ? "var(--accent-soft)"
                    : "var(--bg-subtle)",
                  borderColor: isUser
                    ? "var(--status-open-border)"
                    : "var(--border)",
                }}
              >
                <div className="mb-2 flex items-center justify-between gap-2">
                  <StatusPill
                    tone={isUser ? "open" : isAssistant ? "merged" : "neutral"}
                  >
                    {label}
                  </StatusPill>
                  {msg.timestamp != null && (
                    <span
                      className="tabular text-[11.5px]"
                      style={{ color: "var(--fg-muted)" }}
                    >
                      {formatTimestamp(msg.timestamp)}
                    </span>
                  )}
                </div>
                <pre
                  className="font-mono-code m-0 whitespace-pre-wrap break-words text-[12.5px] leading-relaxed"
                  style={{ color: "var(--fg-primary)" }}
                >
                  {msg.content}
                </pre>
              </div>
            );
          })}
        </div>
      </Panel>

      <ConfirmDialog
        open={confirmRetract}
        title="Retract session"
        description="Retract this session to remove it from team search and pull request links. Team members cannot read this transcript after retraction."
        confirmLabel="Retract session"
        danger
        loading={retractMutation.isPending}
        error={
          retractMutation.isError
            ? getErrorMessage(retractMutation.error, "Failed to retract session.")
            : null
        }
        onConfirm={() => retractMutation.mutate()}
        onClose={() => {
          if (!retractMutation.isPending) {
            retractMutation.reset();
            setConfirmRetract(false);
          }
        }}
      />
    </div>
  );
}
