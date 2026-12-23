import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, FolderGit2, Plus, UserCog } from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import type { Role, Visibility } from "@/api/types";
import { formatTimestamp } from "@/lib/format";
import { Button } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Panel";
import { CodeChip, StatusPill } from "@/components/ui/StatusPill";
import { EmptyState, ErrorBanner } from "@/components/ui/Feedback";
import { TableSkeleton } from "@/components/ui/Skeleton";

export function AdminGroupsPage() {
  const queryClient = useQueryClient();

  const [hostPrefix, setHostPrefix] = useState("");
  const [visibility, setVisibility] = useState<Visibility>("private");
  const [maintainerOnly, setMaintainerOnly] = useState(false);
  const [groupSuccess, setGroupSuccess] = useState<string | null>(null);

  const [repoRemote, setRepoRemote] = useState("");
  const [memberEmail, setMemberEmail] = useState("");
  const [memberRole, setMemberRole] = useState<Role>("developer");
  const [memberSuccess, setMemberSuccess] = useState<string | null>(null);

  const groupsQuery = useQuery({
    queryKey: ["admin", "groups"],
    queryFn: () => api.getAdminGroups(),
  });

  const dashboardQuery = useQuery({
    queryKey: ["dashboard"],
    queryFn: () => api.getDashboard(),
  });

  const usersQuery = useQuery({
    queryKey: ["admin", "users"],
    queryFn: () => api.getAdminUsers(),
  });

  const createGroupMutation = useMutation({
    mutationFn: () =>
      api.createAdminGroup({
        host_prefix: hostPrefix.trim(),
        visibility,
        maintainer_only_create: maintainerOnly,
      }),
    onSuccess: (created) => {
      setHostPrefix("");
      setMaintainerOnly(false);
      setGroupSuccess(`Created group ${created.host_prefix}.`);
      queryClient.invalidateQueries({ queryKey: ["admin", "groups"] });
      queryClient.invalidateQueries({ queryKey: ["admin", "overview"] });
    },
  });

  const setMemberMutation = useMutation({
    mutationFn: () =>
      api.setProjectMember({
        repo_remote: repoRemote.trim(),
        email: memberEmail.trim(),
        role: memberRole,
      }),
    onSuccess: () => {
      setMemberSuccess(
        `Assigned ${memberRole} role to ${memberEmail.trim()} on ${repoRemote.trim()}.`,
      );
      setRepoRemote("");
      setMemberEmail("");
      queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  const handleCreateGroup = (e: FormEvent) => {
    e.preventDefault();
    if (!hostPrefix.trim()) {
      return;
    }
    setGroupSuccess(null);
    createGroupMutation.mutate();
  };

  const handleAssignMember = (e: FormEvent) => {
    e.preventDefault();
    if (!repoRemote.trim() || !memberEmail.trim()) {
      return;
    }
    setMemberSuccess(null);
    setMemberMutation.mutate();
  };

  const groups = groupsQuery.data ?? [];

  return (
    <div className="space-y-5">
      <h1 className="m-0 text-[20px] font-semibold tracking-[-0.02em]">
        Repository Groups and Access
      </h1>

      {groupsQuery.isError && (
        <ErrorBanner
          message={getErrorMessage(
            groupsQuery.error,
            "Failed to load tenant groups.",
          )}
          onRetry={() => groupsQuery.refetch()}
        />
      )}

      <Panel
        title="Repository Groups"
        count={groupsQuery.isLoading ? undefined : groups.length}
        description="Repository prefixes define which Git organizations can sync to this workspace, their default visibility, and who can enable new repositories."
        noPadding
      >
        {groupsQuery.isLoading ? (
          <TableSkeleton rows={3} cols={6} />
        ) : groups.length === 0 ? (
          <EmptyState
            icon={<FolderGit2 size={16} />}
            title="No repository groups configured"
            description="Create a group with a repository prefix, for example github.com/acme, before enabling repositories."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="console-table">
              <thead>
                <tr>
                  <th>Repository Prefix</th>
                  <th>Visibility</th>
                  <th>Project Creation</th>
                  <th>Projects</th>
                  <th>Members</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {groups.map((g) => (
                  <tr key={g.group_id}>
                    <td>
                      <CodeChip>{g.host_prefix}</CodeChip>
                    </td>
                    <td>
                      <StatusPill
                        tone={g.visibility === "internal" ? "open" : "neutral"}
                      >
                        {g.visibility}
                      </StatusPill>
                    </td>
                    <td>
                      {g.maintainer_only_create ? (
                        <StatusPill tone="warn">Maintainers only</StatusPill>
                      ) : (
                        <StatusPill tone="neutral">All developers</StatusPill>
                      )}
                    </td>
                    <td className="tabular font-medium">{g.project_count}</td>
                    <td className="tabular font-medium">{g.member_count}</td>
                    <td
                      className="tabular whitespace-nowrap text-[12.5px]"
                      style={{ color: "var(--fg-secondary)" }}
                    >
                      {formatTimestamp(g.created_at_ms)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <div className="grid gap-5 lg:grid-cols-2">
        <Panel
          title="Create Group"
          description="Allow repositories under a Git host and organization, for example github.com/acme."
        >
          <form onSubmit={handleCreateGroup} className="space-y-3.5">
            <div className="space-y-1">
              <label
                htmlFor="host-prefix"
                className="block text-[12.5px] font-medium"
              >
                Repository prefix
              </label>
              <input
                id="host-prefix"
                type="text"
                value={hostPrefix}
                onChange={(e) => setHostPrefix(e.target.value)}
                placeholder="github.com/acme"
                className="console-input font-mono-code"
                required
              />
            </div>

            <div className="space-y-1">
              <label
                htmlFor="group-visibility"
                className="block text-[12.5px] font-medium"
              >
                Default visibility
              </label>
              <select
                id="group-visibility"
                value={visibility}
                onChange={(e) => setVisibility(e.target.value as Visibility)}
                className="console-select w-full"
              >
                <option value="private">
                  private (group members, project members, and owners)
                </option>
                <option value="internal">
                  internal (read-only for all workspace users)
                </option>
              </select>
            </div>

            <label className="flex items-center gap-2 text-[13px] cursor-pointer">
              <input
                type="checkbox"
                checked={maintainerOnly}
                onChange={(e) => setMaintainerOnly(e.target.checked)}
                className="h-4 w-4 rounded"
              />
              <span>Restrict project creation to maintainers and owners</span>
            </label>

            {createGroupMutation.isError && (
              <div
                className="rounded-md border px-3 py-2 text-[12.5px]"
                style={{
                  backgroundColor: "var(--status-danger-bg)",
                  borderColor: "var(--status-danger-border)",
                  color: "var(--status-danger-fg)",
                }}
              >
                {getErrorMessage(
                  createGroupMutation.error,
                  "Failed to create group.",
                )}
              </div>
            )}

            {groupSuccess && (
              <div
                className="flex items-center gap-1.5 rounded-md border px-3 py-2 text-[12.5px]"
                style={{
                  backgroundColor: "var(--status-merged-bg)",
                  borderColor: "var(--status-merged-border)",
                  color: "var(--status-merged-fg)",
                }}
              >
                <Check size={14} />
                <span>{groupSuccess}</span>
              </div>
            )}

            <Button
              type="submit"
              variant="primary"
              loading={createGroupMutation.isPending}
            >
              <Plus size={14} />
              Create group
            </Button>
          </form>
        </Panel>

        <Panel
          title="Assign Project Member Role"
          description="Set a role for a user on one enabled repository."
        >
          <form onSubmit={handleAssignMember} className="space-y-3.5">
            <div className="space-y-1">
              <label
                htmlFor="member-repo"
                className="block text-[12.5px] font-medium"
              >
                Repository remote
              </label>
              <input
                id="member-repo"
                list="known-repos"
                type="text"
                value={repoRemote}
                onChange={(e) => setRepoRemote(e.target.value)}
                placeholder="github.com/acme/service"
                className="console-input font-mono-code"
                required
              />
              <datalist id="known-repos">
                {(dashboardQuery.data?.projects ?? []).map((p) => (
                  <option key={p.project_id} value={p.canonical_remote} />
                ))}
              </datalist>
            </div>

            <div className="space-y-1">
              <label
                htmlFor="member-email"
                className="block text-[12.5px] font-medium"
              >
                User email
              </label>
              <input
                id="member-email"
                list="known-users"
                type="email"
                value={memberEmail}
                onChange={(e) => setMemberEmail(e.target.value)}
                placeholder="dev@acme.com"
                className="console-input"
                required
              />
              <datalist id="known-users">
                {(usersQuery.data ?? [])
                  .filter((u) => u.active)
                  .map((u) => (
                    <option key={u.id} value={u.email} />
                  ))}
              </datalist>
            </div>

            <div className="space-y-1">
              <label
                htmlFor="member-role"
                className="block text-[12.5px] font-medium"
              >
                Project role
              </label>
              <select
                id="member-role"
                value={memberRole}
                onChange={(e) => setMemberRole(e.target.value as Role)}
                className="console-select w-full"
              >
                <option value="guest">guest (read-only, all reads logged)</option>
                <option value="developer">developer (sync and search)</option>
                <option value="maintainer">
                  maintainer (retract sessions and manage project)
                </option>
                <option value="owner">owner (full project access)</option>
              </select>
            </div>

            {setMemberMutation.isError && (
              <div
                className="rounded-md border px-3 py-2 text-[12.5px]"
                style={{
                  backgroundColor: "var(--status-danger-bg)",
                  borderColor: "var(--status-danger-border)",
                  color: "var(--status-danger-fg)",
                }}
              >
                {getErrorMessage(
                  setMemberMutation.error,
                  "Failed to assign project role.",
                )}
              </div>
            )}

            {memberSuccess && (
              <div
                className="flex items-center gap-1.5 rounded-md border px-3 py-2 text-[12.5px]"
                style={{
                  backgroundColor: "var(--status-merged-bg)",
                  borderColor: "var(--status-merged-border)",
                  color: "var(--status-merged-fg)",
                }}
              >
                <Check size={14} />
                <span>{memberSuccess}</span>
              </div>
            )}

            <Button
              type="submit"
              variant="primary"
              loading={setMemberMutation.isPending}
            >
              <UserCog size={14} />
              Assign role
            </Button>
          </form>
        </Panel>
      </div>
    </div>
  );
}
