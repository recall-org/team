import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Check, Trash2 } from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import { Button } from "@/components/ui/Button";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { Panel } from "@/components/ui/Panel";

export function RetractedPurgePanel() {
  const [purgeSessionId, setPurgeSessionId] = useState("");
  const [confirmPurge, setConfirmPurge] = useState(false);
  const [purgeNotice, setPurgeNotice] = useState<string | null>(null);

  const purgeMutation = useMutation({
    mutationFn: (sid: string) => api.deleteRetracted(sid),
    onSuccess: (_, sid) => {
      setConfirmPurge(false);
      setPurgeSessionId("");
      setPurgeNotice(
        `Permanently deleted retracted session ${sid} and its duplicate copies.`,
      );
    },
  });

  return (
    <>
      <Panel
        title="Permanent Session Purge"
        description="Permanently delete a retracted session and all duplicate copies from database storage."
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-end gap-2.5">
            <div className="min-w-[260px] flex-1 space-y-1">
              <label
                htmlFor="purge-session-id"
                className="block text-[12.5px] font-medium"
              >
                Retracted session ID
              </label>
              <input
                id="purge-session-id"
                type="text"
                value={purgeSessionId}
                onChange={(e) => {
                  setPurgeSessionId(e.target.value);
                  setPurgeNotice(null);
                }}
                placeholder="Enter the retracted session ID"
                className="console-input font-mono-code"
              />
            </div>
            <Button
              variant="danger"
              disabled={!purgeSessionId.trim()}
              onClick={() => {
                purgeMutation.reset();
                setConfirmPurge(true);
              }}
            >
              <Trash2 size={14} />
              Purge retracted session
            </Button>
          </div>

          {purgeNotice && (
            <div
              className="flex items-center gap-1.5 rounded-md border px-3 py-2 text-[12.5px]"
              style={{
                backgroundColor: "var(--status-merged-bg)",
                borderColor: "var(--status-merged-border)",
                color: "var(--status-merged-fg)",
              }}
            >
              <Check size={14} />
              <span>{purgeNotice}</span>
            </div>
          )}
        </div>
      </Panel>

      <ConfirmDialog
        open={confirmPurge}
        title="Permanently delete retracted session"
        description={`This permanently deletes retracted session ${purgeSessionId.trim()} and all duplicate copies from the database. You cannot undo this action.`}
        confirmLabel="Purge session"
        confirmPhrase="PURGE"
        danger
        loading={purgeMutation.isPending}
        error={
          purgeMutation.isError
            ? getErrorMessage(
                purgeMutation.error,
                "Failed to purge retracted session.",
              )
            : null
        }
        onConfirm={() => purgeMutation.mutate(purgeSessionId.trim())}
        onClose={() => {
          if (!purgeMutation.isPending) {
            purgeMutation.reset();
            setConfirmPurge(false);
          }
        }}
      />
    </>
  );
}
