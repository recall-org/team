import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Check,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import { Button } from "@/components/ui/Button";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { Panel } from "@/components/ui/Panel";
import { StatusPill } from "@/components/ui/StatusPill";
import { ErrorBanner } from "@/components/ui/Feedback";
import { SkeletonBlock } from "@/components/ui/Skeleton";

export function KmsControlsPanel() {
  const queryClient = useQueryClient();
  const [kmsNotice, setKmsNotice] = useState<string | null>(null);
  const [confirmRevokeKms, setConfirmRevokeKms] = useState(false);

  const overviewQuery = useQuery({
    queryKey: ["admin", "overview"],
    queryFn: () => api.getAdminOverview(),
  });

  const flushMutation = useMutation({
    mutationFn: (opts: { revoke_kms: boolean; restore_kms: boolean }) =>
      api.flushKeys(opts),
    onSuccess: (_res, vars) => {
      setConfirmRevokeKms(false);
      if (vars.revoke_kms) {
        setKmsNotice(
          "Session decryption is locked and cached encryption keys were cleared across all servers.",
        );
      } else if (vars.restore_kms) {
        setKmsNotice("Session decryption is restored (key version incremented).");
      } else {
        setKmsNotice("Cached encryption keys were cleared across all servers.");
      }
      queryClient.invalidateQueries({ queryKey: ["admin", "overview"] });
    },
  });

  const overview = overviewQuery.data;

  return (
    <>
      <Panel
        title="Session Encryption Keys (KMS)"
        description="Control cached encryption keys and emergency decryption lockout for this workspace."
      >
        {overviewQuery.isError ? (
          <ErrorBanner
            message={getErrorMessage(
              overviewQuery.error,
              "Failed to load KMS status.",
            )}
            onRetry={() => overviewQuery.refetch()}
          />
        ) : overviewQuery.isLoading || !overview ? (
          <SkeletonBlock className="h-12 w-full" />
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-3 text-[13px]">
              <span style={{ color: "var(--fg-secondary)" }}>
                Current state:
              </span>
              {overview.kms_revoked ? (
                <StatusPill tone="danger">
                  <ShieldAlert size={12} />
                  Decryption Locked
                </StatusPill>
              ) : (
                <StatusPill tone="merged">
                  <ShieldCheck size={12} />
                  Active
                </StatusPill>
              )}
              <span
                className="tabular text-[12.5px]"
                style={{ color: "var(--fg-muted)" }}
              >
                Key version {overview.key_epoch}
              </span>
            </div>

            {kmsNotice && (
              <div
                className="flex items-center gap-1.5 rounded-md border px-3 py-2 text-[12.5px]"
                style={{
                  backgroundColor: "var(--status-merged-bg)",
                  borderColor: "var(--status-merged-border)",
                  color: "var(--status-merged-fg)",
                }}
              >
                <Check size={14} />
                <span>{kmsNotice}</span>
              </div>
            )}

            {flushMutation.isError && !confirmRevokeKms && (
              <ErrorBanner
                message={getErrorMessage(
                  flushMutation.error,
                  "KMS operation failed.",
                )}
              />
            )}

            <div className="flex flex-wrap items-center gap-2.5">
              <Button
                variant="secondary"
                loading={flushMutation.isPending && !confirmRevokeKms}
                onClick={() => {
                  setKmsNotice(null);
                  flushMutation.mutate({
                    revoke_kms: false,
                    restore_kms: false,
                  });
                }}
              >
                <RefreshCw size={14} />
                Clear cached encryption keys
              </Button>

              {overview.kms_revoked ? (
                <Button
                  variant="primary"
                  loading={flushMutation.isPending}
                  onClick={() => {
                    setKmsNotice(null);
                    flushMutation.mutate({
                      revoke_kms: false,
                      restore_kms: true,
                    });
                  }}
                >
                  <KeyRound size={14} />
                  Restore decryption access
                </Button>
              ) : (
                <Button
                  variant="danger"
                  onClick={() => {
                    setKmsNotice(null);
                    flushMutation.reset();
                    setConfirmRevokeKms(true);
                  }}
                >
                  <ShieldAlert size={14} />
                  Lock session decryption
                </Button>
              )}
            </div>
          </div>
        )}
      </Panel>

      <ConfirmDialog
        open={confirmRevokeKms}
        title="Lock session decryption"
        description="This immediately blocks reading encrypted sessions and clears cached encryption keys on every server until an administrator restores access."
        confirmLabel="Lock decryption"
        confirmPhrase="LOCK KMS"
        danger
        loading={flushMutation.isPending}
        error={
          flushMutation.isError
            ? getErrorMessage(
                flushMutation.error,
                "Failed to lock session decryption.",
              )
            : null
        }
        onConfirm={() =>
          flushMutation.mutate({ revoke_kms: true, restore_kms: false })
        }
        onClose={() => {
          if (!flushMutation.isPending) {
            flushMutation.reset();
            setConfirmRevokeKms(false);
          }
        }}
      />
    </>
  );
}
