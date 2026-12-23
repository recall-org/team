import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import {
  ChevronDown,
  ChevronRight,
  Eye,
  EyeOff,
  HelpCircle,
  KeyRound,
  Moon,
  Sun,
  Terminal,
} from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import { useAuth } from "@/lib/auth";
import { useTheme } from "@/lib/theme";
import { BrandMark } from "@/components/BrandMark";
import { Button } from "@/components/ui/Button";
import { CopyButton } from "@/components/ui/CopyButton";
import { StatusPill } from "@/components/ui/StatusPill";

const CLI_WEB_COMMAND = "recall team web";
const PROVISION_COMMAND = `make provision TENANT="Acme" EMAIL="you@example.com"`;
const ISSUE_TOKEN_COMMAND = `make issue-token EMAIL="you@example.com"`;

function CommandBlock({ command }: { command: string }) {
  return (
    <div
      className="flex items-start justify-between gap-2.5 rounded-md border px-3 py-2"
      style={{
        backgroundColor: "var(--bg-surface)",
        borderColor: "var(--border)",
      }}
    >
      <pre
        className="font-mono-code m-0 min-w-0 flex-1 overflow-x-auto whitespace-pre-wrap break-all text-[12px] leading-relaxed"
        style={{ color: "var(--fg-primary)" }}
      >
        {command}
      </pre>
      <div className="shrink-0">
        <CopyButton value={command} />
      </div>
    </div>
  );
}

export function LoginPage() {
  const { session, setAuthenticatedSession } = useAuth();
  const { resolved, cycleTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();
  const [token, setToken] = useState("");
  const [showToken, setShowToken] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [helpOpen, setHelpOpen] = useState(false);

  if (session) {
    return <Navigate to="/" replace />;
  }

  const from = (location.state as { from?: string } | null)?.from ?? "/";
  const origin = window.location.origin;
  const inviteCommand = `recall team login --server ${origin} --invite <invite-code>\n${CLI_WEB_COMMAND}`;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = token.trim();
    if (!trimmed) {
      setError("Enter your API token to sign in.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const nextSession = await api.loginWithToken(trimmed);
      setToken("");
      setAuthenticatedSession(nextSession);
      navigate(from, { replace: true });
    } catch (err) {
      setError(
        getErrorMessage(
          err,
          "The server rejected this token. Make sure that the token is active and paste it again.",
        ),
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="flex min-h-screen flex-col"
      style={{ backgroundColor: "var(--bg-canvas)", color: "var(--fg-primary)" }}
    >
      <header
        className="flex h-12 items-center justify-between border-b px-5"
        style={{
          backgroundColor: "var(--bg-surface)",
          borderColor: "var(--border)",
        }}
      >
        <div className="flex items-center gap-2 font-semibold tracking-[-0.02em]">
          <span style={{ color: "var(--accent)" }}>
            <BrandMark size={19} />
          </span>
          <span className="text-[14px]">Recall Team</span>
        </div>
        <button
          type="button"
          onClick={cycleTheme}
          aria-label="Toggle color theme"
          className="inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-[12.5px] font-medium cursor-pointer"
          style={{
            backgroundColor: "var(--bg-subtle)",
            borderColor: "var(--border)",
            color: "var(--fg-secondary)",
          }}
        >
          {resolved === "dark" ? <Sun size={14} /> : <Moon size={14} />}
          <span>{resolved === "dark" ? "Light" : "Dark"}</span>
        </button>
      </header>

      <main className="mx-auto flex w-full max-w-[520px] flex-1 flex-col justify-center px-4 py-10">
        <div
          className="rounded-lg border p-6 space-y-5"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border)",
          }}
        >
          <div>
            <h1 className="m-0 text-[19px] font-semibold tracking-[-0.02em]">
              Sign in to Recall Team
            </h1>
            <p
              className="m-0 mt-1 text-[13px]"
              style={{ color: "var(--fg-secondary)" }}
            >
              Choose how you want to sign in to this Recall Team server.
            </p>
          </div>

          <section
            className="rounded-md border p-4 space-y-2.5"
            style={{
              backgroundColor: "var(--accent-soft)",
              borderColor: "var(--status-open-border)",
            }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[13.5px] font-semibold">
                <Terminal size={14} style={{ color: "var(--accent)" }} />
                <span>Already using the Recall CLI?</span>
              </div>
              <StatusPill tone="open">Recommended</StatusPill>
            </div>
            <p
              className="m-0 text-[12.5px] leading-relaxed"
              style={{ color: "var(--fg-secondary)" }}
            >
              Run this command on your machine. It opens a signed-in browser tab
              directly, so you do not need to find your token.
            </p>
            <CommandBlock command={CLI_WEB_COMMAND} />
          </section>

          <div className="flex items-center gap-3">
            <div
              className="h-px flex-1"
              style={{ backgroundColor: "var(--border)" }}
            />
            <span
              className="text-[11.5px] font-medium uppercase tracking-[0.04em]"
              style={{ color: "var(--fg-muted)" }}
            >
              Or
            </span>
            <div
              className="h-px flex-1"
              style={{ backgroundColor: "var(--border)" }}
            />
          </div>

          <section className="space-y-3.5">
            <h2 className="m-0 text-[14px] font-semibold tracking-[-0.01em]">
              Sign in with an API token
            </h2>

            <form onSubmit={handleSubmit} className="space-y-3.5" noValidate>
              <div className="space-y-1.5">
                <label
                  htmlFor="api-token"
                  className="flex items-center gap-1.5 text-[12.5px] font-medium"
                  style={{ color: "var(--fg-primary)" }}
                >
                  <KeyRound size={13} style={{ color: "var(--fg-muted)" }} />
                  <span>API token</span>
                </label>
                <div className="relative">
                  <input
                    id="api-token"
                    type={showToken ? "text" : "password"}
                    value={token}
                    onChange={(e) => {
                      setToken(e.target.value);
                      if (error) {
                        setError(null);
                      }
                    }}
                    placeholder="Paste your rtk_... token"
                    autoComplete="off"
                    spellCheck={false}
                    className="console-input font-mono-code pr-10"
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowToken((prev) => !prev)}
                    aria-label={showToken ? "Hide token" : "Show token"}
                    className="absolute inset-y-0 right-0 flex items-center px-2.5 cursor-pointer"
                    style={{ color: "var(--fg-muted)" }}
                  >
                    {showToken ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>

              {error && (
                <div
                  role="alert"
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

              <Button
                type="submit"
                variant="primary"
                loading={submitting}
                className="w-full"
              >
                {submitting ? "Signing in..." : "Sign in"}
              </Button>
            </form>
          </section>

          <section
            className="rounded-md border"
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border)",
            }}
          >
            <button
              type="button"
              aria-expanded={helpOpen}
              onClick={() => setHelpOpen((prev) => !prev)}
              className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left text-[13px] font-medium cursor-pointer"
              style={{ color: "var(--fg-primary)" }}
            >
              <span className="flex items-center gap-2">
                <HelpCircle size={14} style={{ color: "var(--fg-muted)" }} />
                <span>Need a token or setting up a new server?</span>
              </span>
              {helpOpen ? (
                <ChevronDown size={15} style={{ color: "var(--fg-muted)" }} />
              ) : (
                <ChevronRight size={15} style={{ color: "var(--fg-muted)" }} />
              )}
            </button>

            {helpOpen && (
              <div
                className="space-y-4 border-t px-3.5 py-3.5 text-[12.5px] leading-relaxed"
                style={{
                  borderColor: "var(--border)",
                  color: "var(--fg-secondary)",
                }}
              >
                <div className="space-y-1">
                  <div
                    className="font-semibold"
                    style={{ color: "var(--fg-primary)" }}
                  >
                    Lost your token
                  </div>
                  <p className="m-0">
                    The server stores tokens as one-way hashes and cannot show
                    them again. If you lost your token, ask an administrator to
                    send a new invite, or run{" "}
                    <code className="font-mono-code">recall team web</code> on a
                    machine that is still signed in.
                  </p>
                </div>

                <div
                  className="space-y-1.5 border-t pt-3.5"
                  style={{ borderColor: "var(--border)" }}
                >
                  <div
                    className="font-semibold"
                    style={{ color: "var(--fg-primary)" }}
                  >
                    Have an invite code
                  </div>
                  <p className="m-0">
                    Run the commands below with the invite code from your
                    administrator:
                  </p>
                  <CommandBlock command={inviteCommand} />
                </div>

                <div
                  className="space-y-1.5 border-t pt-3.5"
                  style={{ borderColor: "var(--border)" }}
                >
                  <div
                    className="font-semibold"
                    style={{ color: "var(--fg-primary)" }}
                  >
                    Setting up a new server
                  </div>
                  <p className="m-0">
                    If you just deployed this server, create the first workspace
                    owner from the server host:
                  </p>
                  <CommandBlock command={PROVISION_COMMAND} />
                  <p className="m-0 text-[12px]" style={{ color: "var(--fg-muted)" }}>
                    Or run{" "}
                    <code className="font-mono-code">
                      recall-team-server admin provision-owner --tenant &quot;Acme&quot; --email &quot;you@example.com&quot;
                    </code>
                    .
                  </p>
                </div>

                <div
                  className="space-y-1.5 border-t pt-3.5"
                  style={{ borderColor: "var(--border)" }}
                >
                  <div
                    className="font-semibold"
                    style={{ color: "var(--fg-primary)" }}
                  >
                    Sole owner lost token recovery
                  </div>
                  <p className="m-0">
                    If the only owner lost their token, issue a replacement
                    token from the server host:
                  </p>
                  <CommandBlock command={ISSUE_TOKEN_COMMAND} />
                  <p className="m-0 text-[12px]" style={{ color: "var(--fg-muted)" }}>
                    Or run{" "}
                    <code className="font-mono-code">
                      recall-team-server admin issue-token --email &quot;you@example.com&quot;
                    </code>
                    .
                  </p>
                </div>
              </div>
            )}
          </section>
        </div>
      </main>
    </div>
  );
}
