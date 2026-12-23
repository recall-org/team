import { ExternalLink } from "lucide-react";
import { safeHttpUrl } from "@/lib/format";

export function ExternalGithubLink({ url }: { url?: string | null }) {
  const safe = safeHttpUrl(url);
  if (!safe) {
    return null;
  }
  return (
    <a
      href={safe}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex items-center gap-1 text-[12px] font-medium whitespace-nowrap hover:underline"
      style={{ color: "var(--accent)" }}
    >
      <span>GitHub</span>
      <ExternalLink size={12} />
    </a>
  );
}
