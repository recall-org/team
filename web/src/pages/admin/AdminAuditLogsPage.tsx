import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, ScrollText } from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import { formatUtcTimestamp } from "@/lib/format";
import { Button } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Panel";
import { CodeChip, RolePill } from "@/components/ui/StatusPill";
import { EmptyState, ErrorBanner } from "@/components/ui/Feedback";
import { TableSkeleton } from "@/components/ui/Skeleton";

const LIMIT_OPTIONS = [25, 50, 100, 250] as const;

function formatAuditClient(surface: string): string {
  switch (surface.trim().toLowerCase()) {
    case "web_viewer":
      return "Web UI";
    case "cli_or_mcp":
      return "CLI / MCP";
    default:
      return surface;
  }
}

export function AdminAuditLogsPage() {
  const [limit, setLimit] = useState<number>(50);
  const [cursorStack, setCursorStack] = useState<(number | null)[]>([null]);

  const currentBeforeId = cursorStack[cursorStack.length - 1];

  const auditQuery = useQuery({
    queryKey: ["admin", "audit-logs", limit, currentBeforeId],
    queryFn: () =>
      api.getAuditLogs({
        limit,
        before_id: currentBeforeId,
      }),
  });

  const handleLimitChange = (nextLimit: number) => {
    setLimit(nextLimit);
    setCursorStack([null]);
  };

  const handleOlder = () => {
    const next = auditQuery.data?.next_before_id;
    if (next != null) {
      setCursorStack((prev) => [...prev, next]);
    }
  };

  const handleNewer = () => {
    if (cursorStack.length > 1) {
      setCursorStack((prev) => prev.slice(0, -1));
    }
  };

  const entries = auditQuery.data?.entries
    ? [...auditQuery.data.entries].reverse()
    : [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="m-0 text-[20px] font-semibold tracking-[-0.02em]">
          Read Audit Logs
        </h1>
        <div className="flex items-center gap-2 text-[12.5px]">
          <label htmlFor="audit-limit" style={{ color: "var(--fg-secondary)" }}>
            Rows per page
          </label>
          <select
            id="audit-limit"
            value={limit}
            onChange={(e) => handleLimitChange(Number(e.target.value))}
            className="console-select h-8 text-[12.5px]"
          >
            {LIMIT_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                {opt}
              </option>
            ))}
          </select>
        </div>
      </div>

      {auditQuery.isError && (
        <ErrorBanner
          message={getErrorMessage(
            auditQuery.error,
            "Failed to load read audit logs.",
          )}
          onRetry={() => auditQuery.refetch()}
        />
      )}

      <Panel
        title="Session Read Access Trail"
        count={auditQuery.isLoading ? undefined : entries.length}
        noPadding
        action={
          <div className="flex items-center gap-2">
            <span
              className="tabular text-[12px]"
              style={{ color: "var(--fg-muted)" }}
            >
              Page {cursorStack.length}
            </span>
            <Button
              variant="secondary"
              size="sm"
              disabled={cursorStack.length <= 1 || auditQuery.isFetching}
              onClick={handleNewer}
            >
              <ChevronLeft size={14} />
              Newer
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={
                !auditQuery.data?.has_more ||
                auditQuery.data?.next_before_id == null ||
                auditQuery.isFetching
              }
              onClick={handleOlder}
            >
              Older
              <ChevronRight size={14} />
            </Button>
          </div>
        }
      >
        {auditQuery.isLoading ? (
          <TableSkeleton rows={6} cols={7} />
        ) : entries.length === 0 ? (
          <EmptyState
            icon={<ScrollText size={16} />}
            title="No read audit events recorded"
            description="Records appear here when users read another teammate's session transcript or read as a guest."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="console-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Timestamp (UTC)</th>
                  <th>Viewer</th>
                  <th>Role</th>
                  <th>Client</th>
                  <th>Repository</th>
                  <th>Session</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <tr key={entry.id}>
                    <td
                      className="tabular font-mono-code text-[12px]"
                      style={{ color: "var(--fg-muted)" }}
                    >
                      #{entry.id}
                    </td>
                    <td
                      className="tabular whitespace-nowrap text-[12.5px]"
                      style={{ color: "var(--fg-secondary)" }}
                    >
                      {formatUtcTimestamp(entry.viewed_at_ms)}
                    </td>
                    <td className="whitespace-nowrap font-medium">
                      {entry.viewer_email}
                    </td>
                    <td className="whitespace-nowrap">
                      <RolePill role={entry.viewer_role} />
                    </td>
                    <td className="whitespace-nowrap">
                      <CodeChip muted>{formatAuditClient(entry.surface)}</CodeChip>
                    </td>
                    <td className="whitespace-nowrap">
                      <Link
                        to={`/projects/${encodeURIComponent(entry.project_id)}`}
                        className="font-mono-code text-[12px] hover:underline"
                        style={{ color: "var(--fg-secondary)" }}
                      >
                        {entry.canonical_remote}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap">
                      <Link
                        to={`/sessions/${encodeURIComponent(entry.project_id)}/${encodeURIComponent(entry.session_id)}`}
                        className="font-mono-code text-[12px] hover:underline"
                        style={{ color: "var(--accent)" }}
                      >
                        {entry.session_id}
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
