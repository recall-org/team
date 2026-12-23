import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { GitCommitHorizontal } from "lucide-react";
import { isValidCommitSha } from "@/lib/format";
import { Button } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Panel";

export function CommitLookupPage() {
  const navigate = useNavigate();
  const [sha, setSha] = useState("");
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = sha.trim();
    if (!isValidCommitSha(trimmed)) {
      setError("Enter a commit hash with 7 to 64 hexadecimal characters.");
      return;
    }
    setError(null);
    navigate(`/commits/${encodeURIComponent(trimmed)}`);
  };

  return (
    <div className="space-y-5">
      <h1 className="m-0 text-[20px] font-semibold tracking-[-0.02em]">
        Commit Lookup
      </h1>

      <Panel
        title="Find Commit"
        description="Find pull requests and AI sessions linked to a Git commit across repositories you can access."
      >
        <form onSubmit={handleSubmit} className="max-w-xl space-y-2">
          <div className="flex gap-2">
            <input
              type="text"
              value={sha}
              onChange={(e) => {
                setSha(e.target.value);
                if (error) {
                  setError(null);
                }
              }}
              placeholder="Commit hash, for example 8745da3"
              className="console-input font-mono-code flex-1"
              autoFocus
            />
            <Button type="submit" variant="primary">
              <GitCommitHorizontal size={14} />
              Lookup
            </Button>
          </div>
          {error && (
            <p
              className="m-0 text-[12.5px]"
              style={{ color: "var(--status-danger-fg)" }}
            >
              {error}
            </p>
          )}
        </form>
      </Panel>
    </div>
  );
}
