import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, FolderGit2, ShieldAlert, ShieldCheck } from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import { CopyButton } from "@/components/ui/CopyButton";
import { Panel } from "@/components/ui/Panel";
import { StatusPill } from "@/components/ui/StatusPill";
import { ErrorBanner } from "@/components/ui/Feedback";
import { SkeletonBlock } from "@/components/ui/Skeleton";

export function AdminOverviewPage() {
  const overviewQuery = useQuery({
    queryKey: ["admin", "overview"],
    queryFn: () => api.getAdminOverview(),
  });

  if (overviewQuery.isError) {
    return (
      <div className="space-y-4">
        <h1 className="m-0 text-[20px] font-semibold tracking-[-0.02em]">
          Admin Overview
        </h1>
        <ErrorBanner
          message={getErrorMessage(
            overviewQuery.error,
            "The admin overview failed to load.",
          )}
          onRetry={() => overviewQuery.refetch()}
        />
      </div>
    );
  }

  const data = overviewQuery.data;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="m-0 text-[20px] font-semibold tracking-[-0.02em]">
            Admin Overview
          </h1>
          {data && (
            <div className="mt-1 flex flex-wrap items-center gap-2 text-[12.5px]">
              <span style={{ color: "var(--fg-secondary)" }}>
                {data.tenant_name}
              </span>
              <code
                className="font-mono-code rounded border px-1.5 py-0.5 text-[11.5px]"
                style={{
                  backgroundColor: "var(--bg-subtle)",
                  borderColor: "var(--border)",
                  color: "var(--fg-muted)",
                }}
              >
                {data.tenant_id}
              </code>
              <CopyButton value={data.tenant_id} label="Copy ID" />
            </div>
          )}
        </div>
      </div>

      {data && data.group_count === 0 && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3.5"
          style={{
            backgroundColor: "var(--status-open-bg)",
            borderColor: "var(--status-open-border)",
          }}
        >
          <div className="flex items-start gap-2.5">
            <FolderGit2
              size={17}
              className="mt-0.5 shrink-0"
              style={{ color: "var(--status-open-fg)" }}
            />
            <div>
              <div
                className="text-[13.5px] font-semibold"
                style={{ color: "var(--status-open-fg)" }}
              >
                Step 1: Create a repository group
              </div>
              <p
                className="m-0 mt-0.5 text-[13px]"
                style={{ color: "var(--fg-secondary)" }}
              >
                No repository groups exist yet. Developers cannot enable sync
                until you allow at least one repository prefix.
              </p>
            </div>
          </div>
          <Link
            to="/admin/groups"
            className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md px-3 text-[12.5px] font-medium no-underline hover:opacity-90"
            style={{
              backgroundColor: "var(--accent)",
              color: "var(--accent-fg)",
            }}
          >
            <span>Create a group</span>
            <ArrowRight size={13} />
          </Link>
        </div>
      )}

      <Panel noPadding>
        {overviewQuery.isLoading || !data ? (
          <div className="grid grid-cols-2 gap-4 p-4 sm:grid-cols-4">
            <SkeletonBlock className="h-12 w-full" />
            <SkeletonBlock className="h-12 w-full" />
            <SkeletonBlock className="h-12 w-full" />
            <SkeletonBlock className="h-12 w-full" />
          </div>
        ) : (
          <div
            className="grid grid-cols-2 divide-y sm:grid-cols-4 sm:divide-x sm:divide-y-0"
            style={{ borderColor: "var(--border)" }}
          >
            <div className="p-4" style={{ borderColor: "var(--border)" }}>
              <div
                className="text-[11.5px] font-medium uppercase tracking-[0.04em]"
                style={{ color: "var(--fg-muted)" }}
              >
                Active Users
              </div>
              <div className="tabular mt-1 text-[22px] font-semibold">
                {data.active_user_count}
                <span
                  className="ml-1 text-[13px] font-normal"
                  style={{ color: "var(--fg-muted)" }}
                >
                  / {data.total_user_count}
                </span>
              </div>
            </div>

            <Link
              to="/admin/groups"
              className="block p-4 no-underline transition-colors hover:opacity-85"
              style={{ borderColor: "var(--border)", color: "inherit" }}
            >
              <div
                className="flex items-center justify-between gap-1 text-[11.5px] font-medium uppercase tracking-[0.04em]"
                style={{ color: "var(--fg-muted)" }}
              >
                <span>Groups</span>
                <ArrowRight size={12} style={{ color: "var(--accent)" }} />
              </div>
              <div className="tabular mt-1 text-[22px] font-semibold">
                {data.group_count}
              </div>
            </Link>

            <div className="p-4" style={{ borderColor: "var(--border)" }}>
              <div
                className="text-[11.5px] font-medium uppercase tracking-[0.04em]"
                style={{ color: "var(--fg-muted)" }}
              >
                Projects
              </div>
              <div className="tabular mt-1 text-[22px] font-semibold">
                {data.project_count}
              </div>
            </div>

            <div className="p-4" style={{ borderColor: "var(--border)" }}>
              <div
                className="text-[11.5px] font-medium uppercase tracking-[0.04em]"
                style={{ color: "var(--fg-muted)" }}
              >
                Read Audit Events
              </div>
              <div className="tabular mt-1 text-[22px] font-semibold">
                {data.read_audit_count}
              </div>
            </div>
          </div>
        )}
      </Panel>

      <Panel title="Security and Integrations" noPadding>
        {overviewQuery.isLoading || !data ? (
          <div className="space-y-3 p-4">
            <SkeletonBlock className="h-8 w-full" />
            <SkeletonBlock className="h-8 w-full" />
            <SkeletonBlock className="h-8 w-full" />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="console-table">
              <thead>
                <tr>
                  <th>Control</th>
                  <th>Status</th>
                  <th>Details</th>
                  <th>Manage</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td className="font-medium">Session Encryption (KMS)</td>
                  <td>
                    {data.kms_revoked ? (
                      <StatusPill tone="danger">
                        <ShieldAlert size={12} />
                        Locked
                      </StatusPill>
                    ) : (
                      <StatusPill tone="merged">
                        <ShieldCheck size={12} />
                        Active
                      </StatusPill>
                    )}
                  </td>
                  <td
                    className="tabular text-[12.5px]"
                    style={{ color: "var(--fg-secondary)" }}
                  >
                    Key version {data.key_epoch}
                  </td>
                  <td>
                    <Link
                      to="/admin/security"
                      className="inline-flex items-center gap-1 text-[12.5px] font-medium hover:underline"
                      style={{ color: "var(--accent)" }}
                    >
                      <span>Manage keys</span>
                      <ArrowRight size={12} />
                    </Link>
                  </td>
                </tr>

                <tr>
                  <td className="font-medium">GitHub Webhook</td>
                  <td>
                    {data.webhook_configured ? (
                      <StatusPill tone="merged">Configured</StatusPill>
                    ) : (
                      <StatusPill tone="warn">Not configured</StatusPill>
                    )}
                  </td>
                  <td
                    className="font-mono-code text-[12px]"
                    style={{ color: "var(--fg-secondary)" }}
                  >
                    {window.location.origin}/v1/webhooks/github/{data.tenant_id}
                  </td>
                  <td>
                    <Link
                      to="/admin/security"
                      className="inline-flex items-center gap-1 text-[12.5px] font-medium hover:underline"
                      style={{ color: "var(--accent)" }}
                    >
                      <span>Configure</span>
                      <ArrowRight size={12} />
                    </Link>
                  </td>
                </tr>

                <tr>
                  <td className="font-medium">Sensitive Data Redaction (PII)</td>
                  <td>
                    <StatusPill tone={data.pii_pattern_count > 0 ? "open" : "neutral"}>
                      <span className="tabular">{data.pii_pattern_count}</span> active
                    </StatusPill>
                  </td>
                  <td
                    className="text-[12.5px]"
                    style={{ color: "var(--fg-secondary)" }}
                  >
                    Scrubs matching text on developer machines before upload
                  </td>
                  <td>
                    <Link
                      to="/admin/security"
                      className="inline-flex items-center gap-1 text-[12.5px] font-medium hover:underline"
                      style={{ color: "var(--accent)" }}
                    >
                      <span>Edit rules</span>
                      <ArrowRight size={12} />
                    </Link>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
