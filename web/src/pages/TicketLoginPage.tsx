import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { AlertTriangle, Loader2 } from "lucide-react";
import { api } from "@/api/client";
import { getErrorMessage } from "@/api/http";
import type { BrowserSessionResponse } from "@/api/types";
import { useAuth } from "@/lib/auth";
import { BrandMark } from "@/components/BrandMark";

const pendingTickets = new Map<string, Promise<BrowserSessionResponse>>();

function redeemTicketOnce(ticket: string): Promise<BrowserSessionResponse> {
  const existing = pendingTickets.get(ticket);
  if (existing) {
    return existing;
  }
  const promise = api.loginWithTicket(ticket);
  pendingTickets.set(ticket, promise);
  return promise;
}

export function TicketLoginPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { setAuthenticatedSession } = useAuth();
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const ticket = searchParams.get("t")?.trim() ?? "";
    window.history.replaceState({}, "", "/login/ticket");

    if (!ticket) {
      setError("This sign-in link is missing a token.");
      return;
    }

    let cancelled = false;
    redeemTicketOnce(ticket)
      .then((nextSession) => {
        if (cancelled) {
          return;
        }
        setAuthenticatedSession(nextSession);
        navigate("/", { replace: true });
      })
      .catch((err) => {
        if (cancelled) {
          return;
        }
        setError(
          getErrorMessage(
            err,
            "This sign-in link expired or was used before.",
          ),
        );
      });

    return () => {
      cancelled = true;
    };
  }, [navigate, searchParams, setAuthenticatedSession]);

  return (
    <div
      className="flex min-h-screen flex-col items-center justify-center px-4"
      style={{ backgroundColor: "var(--bg-canvas)", color: "var(--fg-primary)" }}
    >
      <div
        className="w-full max-w-md rounded-lg border p-6"
        style={{
          backgroundColor: "var(--bg-surface)",
          borderColor: "var(--border)",
        }}
      >
        <div className="mb-4 flex items-center gap-2 font-semibold">
          <span style={{ color: "var(--accent)" }}>
            <BrandMark size={19} />
          </span>
          <span className="text-[14px]">Recall Team</span>
        </div>

        {error ? (
          <div className="space-y-4">
            <div
              className="flex items-start gap-2.5 rounded-md border p-3 text-[13px]"
              style={{
                backgroundColor: "var(--status-danger-bg)",
                borderColor: "var(--status-danger-border)",
                color: "var(--status-danger-fg)",
              }}
            >
              <AlertTriangle size={16} className="mt-0.5 shrink-0" />
              <div>
                <div className="font-semibold">Sign-in failed</div>
                <p className="m-0 mt-1">{error}</p>
              </div>
            </div>
            <p
              className="m-0 text-[13px]"
              style={{ color: "var(--fg-secondary)" }}
            >
              Run <code className="font-mono-code">recall team web</code> to
              open a new sign-in link, or sign in with your API token.
            </p>
            <Link
              to="/login"
              className="inline-flex h-9 items-center justify-center rounded-md px-3.5 text-[13px] font-medium no-underline"
              style={{
                backgroundColor: "var(--accent)",
                color: "var(--accent-fg)",
              }}
            >
              Go to sign in
            </Link>
          </div>
        ) : (
          <div
            className="flex items-center gap-2.5 text-[13.5px]"
            style={{ color: "var(--fg-secondary)" }}
          >
            <Loader2 size={16} className="animate-spin" />
            <span>Signing you in...</span>
          </div>
        )}
      </div>
    </div>
  );
}
