import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { MailPlus, UserX, Users } from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import type { InviteUserResponse, Role } from "@/api/types";
import { formatTimestamp } from "@/lib/format";
import { Button } from "@/components/ui/Button";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { CopyButton } from "@/components/ui/CopyButton";
import { Panel } from "@/components/ui/Panel";
import { CodeChip, RolePill, StatusPill } from "@/components/ui/StatusPill";
import { EmptyState, ErrorBanner } from "@/components/ui/Feedback";
import { TableSkeleton } from "@/components/ui/Skeleton";

export function AdminUsersPage() {
  const queryClient = useQueryClient();

  const [email, setEmail] = useState("");
  const [groupPrefix, setGroupPrefix] = useState("");
  const [groupRole, setGroupRole] = useState<Role>("developer");
  const [tenantRole, setTenantRole] = useState<"" | Role>("");
  const [ttlHours, setTtlHours] = useState("72");
  const [createdInvite, setCreatedInvite] =
    useState<InviteUserResponse | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<string | null>(null);

  const usersQuery = useQuery({
    queryKey: ["admin", "users"],
    queryFn: () => api.getAdminUsers(),
  });

  const invitesQuery = useQuery({
    queryKey: ["admin", "invites"],
    queryFn: () => api.getAdminInvites(),
  });

  const groupsQuery = useQuery({
    queryKey: ["admin", "groups"],
    queryFn: () => api.getAdminGroups(),
  });

  const createInviteMutation = useMutation({
    mutationFn: () => {
      const parsedTtl = Number.parseInt(ttlHours, 10);
      return api.createAdminInvite({
        email: email.trim(),
        group_prefix: groupPrefix || undefined,
        group_role: groupPrefix ? groupRole : undefined,
        tenant_role: tenantRole || undefined,
        ttl_hours: Number.isFinite(parsedTtl) && parsedTtl > 0 ? parsedTtl : 72,
      });
    },
    onSuccess: (res) => {
      setCreatedInvite(res);
      setEmail("");
      queryClient.invalidateQueries({ queryKey: ["admin", "invites"] });
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (targetEmail: string) => api.revokeAdminUser(targetEmail),
    onSuccess: () => {
      setRevokeTarget(null);
      queryClient.invalidateQueries({ queryKey: ["admin", "users"] });
      queryClient.invalidateQueries({ queryKey: ["admin", "invites"] });
      queryClient.invalidateQueries({ queryKey: ["admin", "overview"] });
    },
  });

  const handleInviteSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!email.trim()) {
      return;
    }
    createInviteMutation.mutate();
  };

  const loginCommand = createdInvite
    ? `recall team login --server ${window.location.origin} --invite ${createdInvite.invite_code}`
    : "";

  const users = usersQuery.data ?? [];
  const invites = invitesQuery.data ?? [];
  const groups = groupsQuery.data ?? [];
  const now = Date.now();

  return (
    <div className="space-y-5">
      <h1 className="m-0 text-[20px] font-semibold tracking-[-0.02em]">
        Users & Invites
      </h1>

      <Panel
        title="Invite Team Member"
        description="Create a single-use invite code for one email address. Use this to add a teammate or replace a lost token."
      >
        <form onSubmit={handleInviteSubmit} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
            <div className="space-y-1 sm:col-span-2 lg:col-span-2">
              <label
                htmlFor="invite-email"
                className="block text-[12.5px] font-medium"
              >
                Email
              </label>
              <input
                id="invite-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="engineer@acme.com"
                className="console-input"
                required
              />
            </div>

            <div className="space-y-1 lg:col-span-2">
              <label
                htmlFor="invite-group"
                className="block text-[12.5px] font-medium"
              >
                Group (optional)
              </label>
              <select
                id="invite-group"
                value={groupPrefix}
                onChange={(e) => setGroupPrefix(e.target.value)}
                className="console-select w-full"
              >
                <option value="">None</option>
                {groups.map((g) => (
                  <option key={g.group_id} value={g.host_prefix}>
                    {g.host_prefix}
                  </option>
                ))}
              </select>
              {!groupsQuery.isLoading && groups.length === 0 && (
                <p
                  className="m-0 text-[11.5px]"
                  style={{ color: "var(--fg-muted)" }}
                >
                  No groups exist yet. Create a group in{" "}
                  <Link
                    to="/admin/groups"
                    className="underline"
                    style={{ color: "var(--accent)" }}
                  >
                    Groups &amp; Access
                  </Link>{" "}
                  first.
                </p>
              )}
            </div>

            <div className="space-y-1 lg:col-span-2">
              <label
                htmlFor="invite-group-role"
                className="block text-[12.5px] font-medium"
              >
                Group role
              </label>
              <select
                id="invite-group-role"
                value={groupRole}
                onChange={(e) => setGroupRole(e.target.value as Role)}
                disabled={!groupPrefix}
                className="console-select w-full disabled:opacity-50"
              >
                <option value="guest">guest</option>
                <option value="developer">developer</option>
                <option value="maintainer">maintainer</option>
                <option value="owner">owner</option>
              </select>
            </div>

            <div className="space-y-1 lg:col-span-4">
              <label
                htmlFor="invite-tenant-role"
                className="block text-[12.5px] font-medium"
              >
                Workspace role
              </label>
              <select
                id="invite-tenant-role"
                value={tenantRole}
                onChange={(e) => setTenantRole(e.target.value as "" | Role)}
                className="console-select w-full"
              >
                <option value="">Standard (no admin access)</option>
                <option value="owner">Owner (full admin access)</option>
              </select>
            </div>

            <div className="space-y-1 lg:col-span-2">
              <label
                htmlFor="invite-ttl"
                className="block text-[12.5px] font-medium"
              >
                Expires in (hours)
              </label>
              <input
                id="invite-ttl"
                type="number"
                min={1}
                max={720}
                value={ttlHours}
                onChange={(e) => setTtlHours(e.target.value)}
                className="console-input tabular"
              />
            </div>
          </div>

          {createInviteMutation.isError && (
            <div
              className="rounded-md border px-3 py-2 text-[12.5px]"
              style={{
                backgroundColor: "var(--status-danger-bg)",
                borderColor: "var(--status-danger-border)",
                color: "var(--status-danger-fg)",
              }}
            >
              {getErrorMessage(
                createInviteMutation.error,
                "Failed to create invite.",
              )}
            </div>
          )}

          <Button
            type="submit"
            variant="primary"
            loading={createInviteMutation.isPending}
          >
            <MailPlus size={14} />
            Create invite
          </Button>
        </form>

        {createdInvite && (
          <div
            className="mt-4 space-y-2.5 rounded-md border p-3.5"
            style={{
              backgroundColor: "var(--status-merged-bg)",
              borderColor: "var(--status-merged-border)",
            }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div
                className="text-[13px] font-semibold"
                style={{ color: "var(--status-merged-fg)" }}
              >
                One-time invite created for {createdInvite.email}
              </div>
              <span
                className="tabular text-[12px]"
                style={{ color: "var(--fg-secondary)" }}
              >
                Expires {formatTimestamp(createdInvite.expires_at_ms)}
              </span>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 rounded border px-3 py-2" style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border)" }}>
              <div className="min-w-0">
                <div
                  className="text-[11px] font-semibold uppercase tracking-[0.04em]"
                  style={{ color: "var(--fg-muted)" }}
                >
                  Invite code (shown once)
                </div>
                <code className="font-mono-code break-all text-[12.5px]">
                  {createdInvite.invite_code}
                </code>
              </div>
              <CopyButton value={createdInvite.invite_code} label="Copy code" />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 rounded border px-3 py-2" style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border)" }}>
              <div className="min-w-0 space-y-1">
                <div
                  className="text-[11px] font-semibold uppercase tracking-[0.04em]"
                  style={{ color: "var(--fg-muted)" }}
                >
                  Send this sign-in command to the user
                </div>
                <code className="font-mono-code block break-all text-[12px]">
                  {loginCommand}
                </code>
                <p
                  className="m-0 text-[12px]"
                  style={{ color: "var(--fg-muted)" }}
                >
                  After signing in, they can run{" "}
                  <code className="font-mono-code">recall team web</code> to
                  open this console.
                </p>
              </div>
              <CopyButton value={loginCommand} label="Copy command" />
            </div>
          </div>
        )}
      </Panel>

      {usersQuery.isError && (
        <ErrorBanner
          message={getErrorMessage(usersQuery.error, "Failed to load users.")}
          onRetry={() => usersQuery.refetch()}
        />
      )}

      <Panel
        title="Tenant Users"
        count={usersQuery.isLoading ? undefined : users.length}
        noPadding
      >
        {usersQuery.isLoading ? (
          <TableSkeleton rows={4} cols={6} />
        ) : users.length === 0 ? (
          <EmptyState
            icon={<Users size={16} />}
            title="No users found"
            description="Invited users appear here after they run the sign-in command."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="console-table">
              <thead>
                <tr>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th>Revoked</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="font-medium">{u.email}</td>
                    <td>
                      <div className="flex items-center gap-1.5">
                        <RolePill role={u.tenant_role ?? "standard"} />
                        {u.is_admin && u.tenant_role !== "owner" && (
                          <StatusPill tone="open">admin</StatusPill>
                        )}
                      </div>
                    </td>
                    <td>
                      {u.active ? (
                        <StatusPill tone="merged">Active</StatusPill>
                      ) : (
                        <StatusPill tone="danger">Revoked</StatusPill>
                      )}
                    </td>
                    <td
                      className="tabular whitespace-nowrap text-[12.5px]"
                      style={{ color: "var(--fg-secondary)" }}
                    >
                      {formatTimestamp(u.created_at_ms)}
                    </td>
                    <td
                      className="tabular whitespace-nowrap text-[12.5px]"
                      style={{ color: "var(--fg-secondary)" }}
                    >
                      {formatTimestamp(u.revoked_at_ms)}
                    </td>
                    <td>
                      {u.active && (
                        <Button
                          variant="danger"
                          size="sm"
                          onClick={() => setRevokeTarget(u.email)}
                        >
                          <UserX size={13} />
                          Revoke
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {invitesQuery.isError && (
        <ErrorBanner
          message={getErrorMessage(
            invitesQuery.error,
            "Failed to load invites.",
          )}
          onRetry={() => invitesQuery.refetch()}
        />
      )}

      <Panel
        title="Invites"
        count={invitesQuery.isLoading ? undefined : invites.length}
        noPadding
      >
        {invitesQuery.isLoading ? (
          <TableSkeleton rows={3} cols={6} />
        ) : invites.length === 0 ? (
          <EmptyState
            icon={<MailPlus size={16} />}
            title="No invites recorded"
            description="Create an invite above to onboard a developer or owner."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="console-table">
              <thead>
                <tr>
                  <th>Email</th>
                  <th>Workspace Role</th>
                  <th>Group</th>
                  <th>Group Role</th>
                  <th>Expires</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {invites.map((inv, idx) => {
                  const consumed = inv.consumed_at_ms != null;
                  const expired = !consumed && inv.expires_at_ms < now;
                  return (
                    <tr key={`${inv.email}-${inv.expires_at_ms}-${idx}`}>
                      <td className="font-medium">{inv.email}</td>
                      <td>
                        {inv.tenant_role ? (
                          <RolePill role={inv.tenant_role} />
                        ) : (
                          <span style={{ color: "var(--fg-muted)" }}>-</span>
                        )}
                      </td>
                      <td>
                        {inv.group_prefix ? (
                          <CodeChip>{inv.group_prefix}</CodeChip>
                        ) : (
                          <span style={{ color: "var(--fg-muted)" }}>-</span>
                        )}
                      </td>
                      <td>
                        {inv.group_role ? (
                          <RolePill role={inv.group_role} />
                        ) : (
                          <span style={{ color: "var(--fg-muted)" }}>-</span>
                        )}
                      </td>
                      <td
                        className="tabular whitespace-nowrap text-[12.5px]"
                        style={{ color: "var(--fg-secondary)" }}
                      >
                        {formatTimestamp(inv.expires_at_ms)}
                      </td>
                      <td>
                        {consumed ? (
                          <StatusPill tone="merged">Consumed</StatusPill>
                        ) : expired ? (
                          <StatusPill tone="neutral">Expired</StatusPill>
                        ) : (
                          <StatusPill tone="open">Pending</StatusPill>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <ConfirmDialog
        open={revokeTarget !== null}
        title="Revoke user access"
        description={`Revoking ${revokeTarget ?? ""} immediately signs them out, invalidates all their API tokens and pending invites, and clears cached encryption keys.`}
        confirmLabel="Revoke user"
        danger
        loading={revokeMutation.isPending}
        error={
          revokeMutation.isError
            ? getErrorMessage(revokeMutation.error, "Failed to revoke user.")
            : null
        }
        onConfirm={() => {
          if (revokeTarget) {
            revokeMutation.mutate(revokeTarget);
          }
        }}
        onClose={() => {
          if (!revokeMutation.isPending) {
            revokeMutation.reset();
            setRevokeTarget(null);
          }
        }}
      />
    </div>
  );
}
