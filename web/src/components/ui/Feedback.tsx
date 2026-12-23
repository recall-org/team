import type { ReactNode } from "react";
import { AlertCircle, RefreshCw } from "lucide-react";
import { Button } from "./Button";
import { CopyButton } from "./CopyButton";

export function EmptyState({
  icon,
  title,
  description,
  command,
  action,
}: {
  icon?: ReactNode;
  title: string;
  description: string;
  command?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-start gap-1.5 px-4 py-7">
      <div className="flex items-center gap-2">
        {icon && <span style={{ color: "var(--fg-muted)" }}>{icon}</span>}
        <p
          className="m-0 text-[13.5px] font-medium"
          style={{ color: "var(--fg-primary)" }}
        >
          {title}
        </p>
      </div>
      <p
        className="m-0 max-w-2xl text-[13px]"
        style={{ color: "var(--fg-muted)" }}
      >
        {description}
      </p>
      {command && (
        <div
          className="mt-1.5 flex max-w-full flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5"
          style={{
            backgroundColor: "var(--bg-subtle)",
            borderColor: "var(--border)",
          }}
        >
          <code
            className="font-mono-code break-all text-[12px]"
            style={{ color: "var(--fg-primary)" }}
          >
            {command}
          </code>
          <CopyButton value={command} />
        </div>
      )}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorBanner({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-[13px]"
      style={{
        backgroundColor: "var(--status-danger-bg)",
        borderColor: "var(--status-danger-border)",
        color: "var(--status-danger-fg)",
      }}
    >
      <div className="flex items-center gap-2">
        <AlertCircle size={15} className="shrink-0" />
        <span>{message}</span>
      </div>
      {onRetry && (
        <Button variant="secondary" size="sm" onClick={onRetry}>
          <RefreshCw size={13} />
          Retry
        </Button>
      )}
    </div>
  );
}
