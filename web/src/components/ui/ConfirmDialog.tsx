import { useEffect, useRef, useState } from "react";
import { AlertTriangle, X } from "lucide-react";
import { Button } from "./Button";

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  danger?: boolean;
  confirmPhrase?: string;
  loading?: boolean;
  error?: string | null;
  onConfirm: () => void;
  onClose: () => void;
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  danger = true,
  confirmPhrase,
  loading = false,
  error,
  onConfirm,
  onClose,
}: ConfirmDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const [typed, setTyped] = useState("");

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) {
      return;
    }
    if (open) {
      setTyped("");
      if (!dialog.open) {
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.close();
    }
  }, [open]);

  const phraseMismatch = Boolean(confirmPhrase && typed.trim() !== confirmPhrase);

  return (
    <dialog
      ref={ref}
      onCancel={(e) => {
        e.preventDefault();
        if (!loading) {
          onClose();
        }
      }}
      className="m-auto w-full max-w-md rounded-lg border p-0 shadow-xl"
      style={{
        backgroundColor: "var(--bg-surface)",
        borderColor: "var(--border-strong)",
        color: "var(--fg-primary)",
      }}
    >
      <div
        className="flex items-center justify-between border-b px-4 py-3"
        style={{ borderColor: "var(--border)" }}
      >
        <div className="flex items-center gap-2">
          {danger && (
            <AlertTriangle
              size={16}
              style={{ color: "var(--status-danger-fg)" }}
            />
          )}
          <h3 className="m-0 text-[15px] font-semibold">{title}</h3>
        </div>
        <button
          type="button"
          onClick={onClose}
          disabled={loading}
          aria-label="Close dialog"
          className="rounded p-1 cursor-pointer hover:opacity-80"
          style={{ color: "var(--fg-muted)" }}
        >
          <X size={16} />
        </button>
      </div>
      <div className="space-y-3 p-4">
        <p
          className="m-0 text-[13.5px] leading-relaxed"
          style={{ color: "var(--fg-secondary)" }}
        >
          {description}
        </p>
        {confirmPhrase && (
          <div className="space-y-1.5">
            <label
              className="block text-[12.5px] font-medium"
              style={{ color: "var(--fg-primary)" }}
            >
              Type <code className="font-mono-code font-semibold">{confirmPhrase}</code> to confirm
            </label>
            <input
              type="text"
              className="console-input font-mono-code"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              placeholder={confirmPhrase}
              autoComplete="off"
            />
          </div>
        )}
        {error && (
          <div
            className="rounded-md border px-3 py-2 text-[12.5px]"
            style={{
              backgroundColor: "var(--status-danger-bg)",
              borderColor: "var(--status-danger-border)",
              color: "var(--status-danger-fg)",
            }}
          >
            {error}
          </div>
        )}
      </div>
      <div
        className="flex items-center justify-end gap-2 border-t px-4 py-3"
        style={{
          borderColor: "var(--border)",
          backgroundColor: "var(--bg-subtle)",
        }}
      >
        <Button variant="secondary" size="sm" onClick={onClose} disabled={loading}>
          Cancel
        </Button>
        <Button
          variant={danger ? "danger" : "primary"}
          size="sm"
          loading={loading}
          disabled={phraseMismatch}
          onClick={onConfirm}
        >
          {loading ? "Working..." : confirmLabel}
        </Button>
      </div>
    </dialog>
  );
}
