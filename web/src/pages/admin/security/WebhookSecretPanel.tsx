import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Webhook } from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import { Button } from "@/components/ui/Button";
import { CopyButton } from "@/components/ui/CopyButton";
import { Panel } from "@/components/ui/Panel";
import { StatusPill } from "@/components/ui/StatusPill";
import { ErrorBanner } from "@/components/ui/Feedback";
import { SkeletonBlock } from "@/components/ui/Skeleton";

export function WebhookSecretPanel() {
  const queryClient = useQueryClient();
  const [webhookSecret, setWebhookSecret] = useState("");
  const [webhookSaved, setWebhookSaved] = useState(false);

  const forgeQuery = useQuery({
    queryKey: ["admin", "forge"],
    queryFn: () => api.getAdminTenantForge(),
  });

  const saveForgeMutation = useMutation({
    mutationFn: (secret: string) => api.setAdminTenantForge(secret),
    onSuccess: () => {
      setWebhookSecret("");
      setWebhookSaved(true);
      queryClient.invalidateQueries({ queryKey: ["admin", "forge"] });
      queryClient.invalidateQueries({ queryKey: ["admin", "overview"] });
    },
  });

  const handleSaveWebhook = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = webhookSecret.trim();
    if (!trimmed) {
      return;
    }
    setWebhookSaved(false);
    saveForgeMutation.mutate(trimmed);
  };

  const forge = forgeQuery.data;
  const fullWebhookUrl = forge
    ? `${window.location.origin}${forge.tenant_webhook_path}`
    : "";

  return (
    <Panel
      title="GitHub Webhook"
      description="Connect GitHub pull request and push events to this workspace. Copy the webhook URL and set the same secret in GitHub."
    >
      {forgeQuery.isError ? (
        <ErrorBanner
          message={getErrorMessage(
            forgeQuery.error,
            "Failed to load webhook configuration.",
          )}
          onRetry={() => forgeQuery.refetch()}
        />
      ) : forgeQuery.isLoading || !forge ? (
        <SkeletonBlock className="h-16 w-full" />
      ) : (
        <div className="space-y-4">
          <div
            className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2.5"
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border)",
            }}
          >
            <div className="min-w-0 space-y-1">
              <div className="flex items-center gap-2">
                <Webhook size={14} style={{ color: "var(--fg-muted)" }} />
                <span className="text-[12.5px] font-medium">
                  Webhook URL
                </span>
                {forge.configured ? (
                  <StatusPill tone="merged">Secret configured</StatusPill>
                ) : (
                  <StatusPill tone="warn">Not configured</StatusPill>
                )}
              </div>
              <code
                className="font-mono-code block break-all text-[12px]"
                style={{ color: "var(--fg-secondary)" }}
              >
                {fullWebhookUrl}
              </code>
            </div>
            <CopyButton value={fullWebhookUrl} label="Copy URL" />
          </div>

          <form
            onSubmit={handleSaveWebhook}
            className="flex flex-wrap items-end gap-2.5"
          >
            <div className="min-w-[260px] flex-1 space-y-1">
              <label
                htmlFor="webhook-secret"
                className="block text-[12.5px] font-medium"
              >
                {forge.configured
                  ? "Rotate webhook secret"
                  : "Set webhook secret"}
              </label>
              <input
                id="webhook-secret"
                type="password"
                value={webhookSecret}
                onChange={(e) => {
                  setWebhookSecret(e.target.value);
                  setWebhookSaved(false);
                }}
                placeholder="Paste the secret configured in GitHub"
                autoComplete="new-password"
                className="console-input font-mono-code"
                required
              />
            </div>
            <Button
              type="submit"
              variant="primary"
              loading={saveForgeMutation.isPending}
            >
              {forge.configured ? "Rotate secret" : "Save secret"}
            </Button>
          </form>

          {saveForgeMutation.isError && (
            <div
              className="rounded-md border px-3 py-2 text-[12.5px]"
              style={{
                backgroundColor: "var(--status-danger-bg)",
                borderColor: "var(--status-danger-border)",
                color: "var(--status-danger-fg)",
              }}
            >
              {getErrorMessage(
                saveForgeMutation.error,
                "Failed to update webhook secret.",
              )}
            </div>
          )}

          {webhookSaved && (
            <div
              className="flex items-center gap-1.5 rounded-md border px-3 py-2 text-[12.5px]"
              style={{
                backgroundColor: "var(--status-merged-bg)",
                borderColor: "var(--status-merged-border)",
                color: "var(--status-merged-fg)",
              }}
            >
              <Check size={14} />
              <span>Webhook secret updated.</span>
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}
