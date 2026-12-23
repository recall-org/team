import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Plus, Trash2 } from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import type { PiiPatternRule } from "@/api/types";
import { Button } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Panel";
import { ErrorBanner } from "@/components/ui/Feedback";
import { SkeletonBlock } from "@/components/ui/Skeleton";

export function PiiPatternsPanel() {
  const queryClient = useQueryClient();
  const [patterns, setPatterns] = useState<PiiPatternRule[]>([]);
  const [patternsDirty, setPatternsDirty] = useState(false);
  const [piiSaved, setPiiSaved] = useState(false);
  const [piiError, setPiiError] = useState<string | null>(null);

  const piiQuery = useQuery({
    queryKey: ["admin", "pii"],
    queryFn: () => api.getAdminTenantPii(),
  });

  useEffect(() => {
    if (piiQuery.data && !patternsDirty) {
      setPatterns(piiQuery.data.pii_patterns);
    }
  }, [piiQuery.data, patternsDirty]);

  const savePiiMutation = useMutation({
    mutationFn: (next: PiiPatternRule[]) => api.setAdminTenantPii(next),
    onSuccess: () => {
      setPatternsDirty(false);
      setPiiSaved(true);
      setPiiError(null);
      queryClient.invalidateQueries({ queryKey: ["admin", "pii"] });
      queryClient.invalidateQueries({ queryKey: ["admin", "overview"] });
    },
  });

  const handleSavePii = (e: FormEvent) => {
    e.preventDefault();
    setPiiSaved(false);
    const cleaned = patterns.map((p) => ({
      name: p.name.trim(),
      regex: p.regex.trim(),
    }));
    for (const rule of cleaned) {
      if (!rule.name || !rule.regex) {
        setPiiError("Enter both a rule name and a regular expression for every row.");
        return;
      }
    }
    setPiiError(null);
    savePiiMutation.mutate(cleaned);
  };

  return (
    <Panel
      title="Sensitive Data Redaction (PII)"
      description="Regular expressions synced to developer clients to remove secrets and personal data before upload."
    >
      {piiQuery.isError ? (
        <ErrorBanner
          message={getErrorMessage(
            piiQuery.error,
            "Failed to load redaction rules.",
          )}
          onRetry={() => piiQuery.refetch()}
        />
      ) : piiQuery.isLoading ? (
        <SkeletonBlock className="h-16 w-full" />
      ) : (
        <form onSubmit={handleSavePii} className="space-y-3">
          {patterns.length === 0 ? (
            <p className="m-0 text-[13px]" style={{ color: "var(--fg-muted)" }}>
              No custom redaction rules exist yet.
            </p>
          ) : (
            <div className="space-y-2">
              {patterns.map((rule, idx) => (
                <div
                  key={idx}
                  className="grid gap-2 sm:grid-cols-[200px_1fr_auto]"
                >
                  <input
                    type="text"
                    value={rule.name}
                    onChange={(e) => {
                      setPatternsDirty(true);
                      setPiiSaved(false);
                      setPatterns((prev) =>
                        prev.map((item, i) =>
                          i === idx ? { ...item, name: e.target.value } : item,
                        ),
                      );
                    }}
                    placeholder="Rule name, for example internal_key"
                    className="console-input"
                    required
                  />
                  <input
                    type="text"
                    value={rule.regex}
                    onChange={(e) => {
                      setPatternsDirty(true);
                      setPiiSaved(false);
                      setPatterns((prev) =>
                        prev.map((item, i) =>
                          i === idx ? { ...item, regex: e.target.value } : item,
                        ),
                      );
                    }}
                    placeholder="Regular expression"
                    className="console-input font-mono-code"
                    required
                  />
                  <Button
                    variant="ghost"
                    size="sm"
                    aria-label={`Remove pattern ${rule.name || idx + 1}`}
                    onClick={() => {
                      setPatternsDirty(true);
                      setPiiSaved(false);
                      setPatterns((prev) => prev.filter((_, i) => i !== idx));
                    }}
                  >
                    <Trash2 size={14} />
                  </Button>
                </div>
              ))}
            </div>
          )}

          {(piiError || savePiiMutation.isError) && (
            <div
              className="rounded-md border px-3 py-2 text-[12.5px]"
              style={{
                backgroundColor: "var(--status-danger-bg)",
                borderColor: "var(--status-danger-border)",
                color: "var(--status-danger-fg)",
              }}
            >
              {piiError ??
                getErrorMessage(
                  savePiiMutation.error,
                  "Failed to save redaction rules.",
                )}
            </div>
          )}

          {piiSaved && (
            <div
              className="flex items-center gap-1.5 rounded-md border px-3 py-2 text-[12.5px]"
              style={{
                backgroundColor: "var(--status-merged-bg)",
                borderColor: "var(--status-merged-border)",
                color: "var(--status-merged-fg)",
              }}
            >
              <Check size={14} />
              <span>Redaction rules saved.</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              onClick={() => {
                setPatternsDirty(true);
                setPiiSaved(false);
                setPatterns((prev) => [...prev, { name: "", regex: "" }]);
              }}
            >
              <Plus size={14} />
              Add rule
            </Button>
            <Button
              type="submit"
              variant="primary"
              loading={savePiiMutation.isPending}
            >
              Save rules
            </Button>
          </div>
        </form>
      )}
    </Panel>
  );
}
