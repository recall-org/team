import type { ReactNode } from "react";

type PillTone = "merged" | "open" | "warn" | "danger" | "neutral";

const TONE_STYLES: Record<PillTone, { bg: string; fg: string; border: string }> =
  {
    merged: {
      bg: "var(--status-merged-bg)",
      fg: "var(--status-merged-fg)",
      border: "var(--status-merged-border)",
    },
    open: {
      bg: "var(--status-open-bg)",
      fg: "var(--status-open-fg)",
      border: "var(--status-open-border)",
    },
    warn: {
      bg: "var(--status-warn-bg)",
      fg: "var(--status-warn-fg)",
      border: "var(--status-warn-border)",
    },
    danger: {
      bg: "var(--status-danger-bg)",
      fg: "var(--status-danger-fg)",
      border: "var(--status-danger-border)",
    },
    neutral: {
      bg: "var(--status-neutral-bg)",
      fg: "var(--status-neutral-fg)",
      border: "var(--status-neutral-border)",
    },
  };

export function StatusPill({
  tone = "neutral",
  children,
  mono = false,
}: {
  tone?: PillTone;
  children: ReactNode;
  mono?: boolean;
}) {
  const style = TONE_STYLES[tone];
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11.5px] font-medium leading-4 whitespace-nowrap ${
        mono ? "font-mono-code" : ""
      }`}
      style={{
        backgroundColor: style.bg,
        color: style.fg,
        borderColor: style.border,
      }}
    >
      {children}
    </span>
  );
}

export function inferBadgeTone(badge: string): PillTone {
  const lower = badge.toLowerCase();
  if (
    lower.includes("superseded") ||
    lower.includes("replaced") ||
    lower.includes("revert")
  ) {
    return "warn";
  }
  if (lower.includes("retract") || lower.includes("revok")) {
    return "danger";
  }
  if (lower.startsWith("merged") || lower === "active") {
    return "merged";
  }
  if (lower.startsWith("open")) {
    return "open";
  }
  return "neutral";
}

export function OutcomePill({ badge }: { badge?: string | null }) {
  const text = badge?.trim();
  if (!text) {
    return <StatusPill tone="neutral">Synced · No PR yet</StatusPill>;
  }
  return <StatusPill tone={inferBadgeTone(text)}>{text}</StatusPill>;
}

export function PrStatePill({
  state,
  supersededByPr,
}: {
  state: string;
  supersededByPr?: number | null;
}) {
  if (supersededByPr != null) {
    return (
      <StatusPill tone="warn">
        {supersededByPr > 0
          ? `Replaced by #${supersededByPr}`
          : "Reverted"}
      </StatusPill>
    );
  }
  const normalized = state.trim().toLowerCase();
  if (normalized === "merged") {
    return <StatusPill tone="merged">Merged</StatusPill>;
  }
  if (normalized === "open") {
    return <StatusPill tone="open">Open</StatusPill>;
  }
  return <StatusPill tone="neutral">Closed</StatusPill>;
}

export function RolePill({ role }: { role?: string | null }) {
  if (!role) {
    return <StatusPill tone="neutral">member</StatusPill>;
  }
  const lower = role.toLowerCase();
  const tone: PillTone =
    lower === "owner"
      ? "open"
      : lower === "maintainer"
        ? "merged"
        : lower === "guest"
          ? "warn"
          : "neutral";
  return <StatusPill tone={tone}>{lower}</StatusPill>;
}

export function CodeChip({
  children,
  muted = false,
}: {
  children: ReactNode;
  muted?: boolean;
}) {
  return (
    <span
      className="font-mono-code inline-flex items-center rounded border px-1.5 py-0.5 text-[11.5px] leading-4"
      style={{
        backgroundColor: "var(--bg-subtle)",
        borderColor: "var(--border)",
        color: muted ? "var(--fg-secondary)" : "var(--fg-primary)",
      }}
    >
      {children}
    </span>
  );
}
