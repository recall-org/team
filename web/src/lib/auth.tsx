import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  type ReactNode,
} from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Navigate, useLocation } from "react-router-dom";
import { api } from "@/api/client";
import { ApiClientError, setCsrfToken } from "@/api/http";
import type { AuthSessionState } from "@/api/types";

interface AuthContextValue {
  session: AuthSessionState | null;
  isLoading: boolean;
  isAdmin: boolean;
  setAuthenticatedSession: (session: AuthSessionState) => void;
  signOut: () => Promise<void>;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AUTH_SESSION_QUERY_KEY = ["auth", "session"] as const;

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();

  const { data, isLoading } = useQuery<AuthSessionState | null>({
    queryKey: AUTH_SESSION_QUERY_KEY,
    queryFn: async () => {
      try {
        return await api.getSession();
      } catch (err) {
        if (err instanceof ApiClientError && err.status === 401) {
          setCsrfToken(null);
          return null;
        }
        throw err;
      }
    },
    retry: false,
    staleTime: 60_000,
  });

  const session = data ?? null;
  const isAdmin = Boolean(
    session &&
      (session.is_admin ||
        session.user.is_admin ||
        session.user.tenant_role === "owner"),
  );

  const setAuthenticatedSession = useCallback(
    (next: AuthSessionState) => {
      setCsrfToken(next.csrf_token);
      queryClient.setQueryData(AUTH_SESSION_QUERY_KEY, next);
    },
    [queryClient],
  );

  const signOut = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      queryClient.setQueryData(AUTH_SESSION_QUERY_KEY, null);
      queryClient.clear();
    }
  }, [queryClient]);

  const refreshSession = useCallback(async () => {
    await queryClient.invalidateQueries({ queryKey: AUTH_SESSION_QUERY_KEY });
  }, [queryClient]);

  const value = useMemo<AuthContextValue>(
    () => ({
      session,
      isLoading,
      isAdmin,
      setAuthenticatedSession,
      signOut,
      refreshSession,
    }),
    [session, isLoading, isAdmin, setAuthenticatedSession, signOut, refreshSession],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return ctx;
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { session, isLoading } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return (
      <div
        className="flex min-h-screen items-center justify-center text-[13px]"
        style={{ backgroundColor: "var(--bg-canvas)", color: "var(--fg-muted)" }}
      >
        Loading workspace...
      </div>
    );
  }

  if (!session) {
    const next = `${location.pathname}${location.search}`;
    return <Navigate to="/login" state={{ from: next }} replace />;
  }

  return <>{children}</>;
}

export function RequireAdmin({ children }: { children: ReactNode }) {
  const { isAdmin, isLoading, session } = useAuth();

  if (isLoading) {
    return null;
  }

  if (!session) {
    return <Navigate to="/login" replace />;
  }

  if (!isAdmin) {
    return <Navigate to="/" replace />;
  }

  return <>{children}</>;
}
