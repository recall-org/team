import { Link } from "react-router-dom";
import { SearchX } from "lucide-react";
import type { TeamHit } from "@/api/types";
import { cleanPreviewText, formatRelativeTime, formatUtcTimestamp } from "@/lib/format";
import { Button } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Panel";
import { CodeChip, OutcomePill } from "@/components/ui/StatusPill";
import { EmptyState } from "@/components/ui/Feedback";
import { TableSkeleton } from "@/components/ui/Skeleton";

export function SearchResultsPanel({
  query,
  hits,
  isLoading,
  remoteToProjectId,
  showProject,
  onClear,
}: {
  query: string;
  hits: TeamHit[];
  isLoading: boolean;
  remoteToProjectId: Map<string, string>;
  showProject: boolean;
  onClear: () => void;
}) {
  return (
    <Panel
      title={`Search results for "${query}"`}
      count={isLoading ? undefined : hits.length}
      noPadding
      action={
        <Button variant="secondary" size="sm" onClick={onClear}>
          Clear search
        </Button>
      }
    >
      {isLoading ? (
        <TableSkeleton rows={4} cols={showProject ? 6 : 5} />
      ) : hits.length === 0 ? (
        <EmptyState
          icon={<SearchX size={16} />}
          title={`No sessions matched "${query}"`}
          description="Try a shorter keyword, a branch name, or a relative file path."
        />
      ) : (
        <div className="overflow-x-auto">
          <table className="console-table">
            <thead>
              <tr>
                <th>Session</th>
                {showProject && <th>Project</th>}
                <th>Author</th>
                <th>Agent</th>
                <th>Updated</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {hits.map((hit) => {
                const remote = hit.repo_remote ?? "";
                const pid = remoteToProjectId.get(remote);
                const preview = cleanPreviewText(hit.excerpt, 160);
                const ts = hit.updated_at ?? hit.started_at;
                return (
                  <tr key={`${remote}:${hit.session_id}`}>
                    <td className="max-w-md">
                      {pid ? (
                        <Link
                          to={`/sessions/${encodeURIComponent(pid)}/${encodeURIComponent(hit.session_id)}`}
                          className="font-medium hover:underline"
                          style={{ color: "var(--accent)" }}
                        >
                          {hit.title ?? hit.session_id}
                        </Link>
                      ) : (
                        <span className="font-medium">
                          {hit.title ?? hit.session_id}
                        </span>
                      )}
                      {preview && (
                        <p
                          className="m-0 mt-1 text-[12.5px] leading-snug"
                          style={{ color: "var(--fg-secondary)" }}
                        >
                          {preview}
                        </p>
                      )}
                      {hit.event_target && (
                        <div className="mt-1.5">
                          <CodeChip muted>{hit.event_target}</CodeChip>
                        </div>
                      )}
                    </td>
                    {showProject && (
                      <td className="whitespace-nowrap">
                        {pid ? (
                          <Link
                            to={`/projects/${encodeURIComponent(pid)}`}
                            className="font-mono-code text-[12px] hover:underline"
                            style={{ color: "var(--fg-primary)" }}
                          >
                            {remote}
                          </Link>
                        ) : (
                          <code className="font-mono-code text-[12px]">
                            {remote || "-"}
                          </code>
                        )}
                      </td>
                    )}
                    <td className="whitespace-nowrap">
                      {hit.author ?? "unknown"}
                    </td>
                    <td className="whitespace-nowrap">
                      <CodeChip>{hit.source}</CodeChip>
                    </td>
                    <td
                      className="tabular whitespace-nowrap text-[12.5px]"
                      style={{ color: "var(--fg-secondary)" }}
                      title={formatUtcTimestamp(ts)}
                    >
                      {formatRelativeTime(ts)}
                    </td>
                    <td className="whitespace-nowrap">
                      <OutcomePill badge={hit.outcome_badge} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}
