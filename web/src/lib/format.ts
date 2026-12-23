export function toEpochMs(ts: number): number {
  if (!Number.isFinite(ts) || ts <= 0) {
    return 0;
  }
  return ts < 100_000_000_000 ? ts * 1000 : ts;
}

export function formatTimestamp(ts: number | null | undefined): string {
  if (ts == null) {
    return "-";
  }
  const ms = toEpochMs(ts);
  if (ms <= 0) {
    return "-";
  }
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  const utc = `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
  const diffMs = Date.now() - ms;
  if (diffMs < 0 || diffMs >= 30 * 86_400_000) {
    return utc;
  }
  if (diffMs < 60_000) {
    return `${utc} (just now)`;
  }
  if (diffMs < 3_600_000) {
    return `${utc} (${Math.floor(diffMs / 60_000)}m ago)`;
  }
  if (diffMs < 86_400_000) {
    return `${utc} (${Math.floor(diffMs / 3_600_000)}h ago)`;
  }
  return `${utc} (${Math.floor(diffMs / 86_400_000)}d ago)`;
}

export function formatRelativeTime(ts: number | null | undefined): string {
  if (ts == null) {
    return "-";
  }
  const ms = toEpochMs(ts);
  if (ms <= 0) {
    return "-";
  }
  const diffMs = Date.now() - ms;
  if (diffMs < 0 || diffMs >= 30 * 86_400_000) {
    const d = new Date(ms);
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  }
  if (diffMs < 60_000) {
    return "just now";
  }
  if (diffMs < 3_600_000) {
    return `${Math.floor(diffMs / 60_000)}m ago`;
  }
  if (diffMs < 86_400_000) {
    return `${Math.floor(diffMs / 3_600_000)}h ago`;
  }
  return `${Math.floor(diffMs / 86_400_000)}d ago`;
}

export function formatUtcTimestamp(ts: number | null | undefined): string {
  if (ts == null) {
    return "-";
  }
  const ms = toEpochMs(ts);
  if (ms <= 0) {
    return "-";
  }
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
}

export function humanSignalLabel(signal: string): string {
  switch (signal.trim()) {
    case "exact_sha":
      return "Exact commit match";
    case "direct_observation":
      return "Referenced PR or commit";
    case "branch_match":
      return "Same Git branch";
    case "file_overlap":
      return "Shared changed files";
    case "time_window":
      return "Active during PR window";
    case "commit_link":
      return "Matched commit hash";
    default: {
      const words = signal
        .trim()
        .split("_")
        .filter((w) => w.length > 0);
      if (words.length === 0) {
        return "Matched signal";
      }
      const joined = words.join(" ");
      return joined.charAt(0).toUpperCase() + joined.slice(1);
    }
  }
}

export function formatConfidenceTier(tier: string): string {
  switch (tier.trim().toLowerCase()) {
    case "exact_sha":
      return "Exact commit";
    case "branch_and_files":
      return "Branch and files";
    case "patch_correlated":
      return "Patch match";
    default:
      return tier;
  }
}

export function formatPrBadge(
  prNumber: number,
  state: string,
  headBranch: string,
  supersededByPr?: number | null,
): string {
  if (supersededByPr != null) {
    return supersededByPr > 0
      ? `Replaced by PR #${supersededByPr}`
      : "Reverted";
  }
  const normalized = state.trim().toLowerCase();
  if (normalized === "merged") {
    return `Merged PR #${prNumber}`;
  }
  if (normalized === "open") {
    return `Open PR #${prNumber}`;
  }
  return `Closed PR #${prNumber} (${headBranch})`;
}

export function safeHttpUrl(raw: string | null | undefined): string | null {
  if (!raw) {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed || /[\s\x00-\x1f\x7f]/.test(trimmed)) {
    return null;
  }
  if (trimmed.startsWith("https://") || trimmed.startsWith("http://")) {
    return trimmed;
  }
  return null;
}

export function shortSha(sha: string, len = 12): string {
  return sha.slice(0, len);
}

export function isValidCommitSha(raw: string): boolean {
  return /^[0-9a-fA-F]{7,64}$/.test(raw.trim());
}

export function cleanPreviewText(
  raw: string | null | undefined,
  maxLen = 220,
): string | null {
  if (!raw) {
    return null;
  }
  const compact = raw.replace(/\s+/g, " ").trim();
  if (!compact) {
    return null;
  }
  if (compact.length <= maxLen) {
    return compact;
  }
  return `${compact.slice(0, maxLen - 1).trimEnd()}…`;
}
