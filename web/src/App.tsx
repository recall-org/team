import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthProvider, RequireAdmin, RequireAuth } from "@/lib/auth";
import { ThemeProvider } from "@/lib/theme";
import { AppShell } from "@/components/layout/AppShell";
import { LoginPage } from "@/pages/LoginPage";
import { TicketLoginPage } from "@/pages/TicketLoginPage";
import { DashboardPage } from "@/pages/DashboardPage";
import { ProjectDetailPage } from "@/pages/ProjectDetailPage";
import { PullRequestLineagePage } from "@/pages/PullRequestLineagePage";
import { CommitLookupPage } from "@/pages/CommitLookupPage";
import { CommitLineagePage } from "@/pages/CommitLineagePage";
import { SessionDetailPage } from "@/pages/SessionDetailPage";
import { AdminOverviewPage } from "@/pages/admin/AdminOverviewPage";
import { AdminGroupsPage } from "@/pages/admin/AdminGroupsPage";
import { AdminUsersPage } from "@/pages/admin/AdminUsersPage";
import { AdminSecurityPage } from "@/pages/admin/AdminSecurityPage";
import { AdminAuditLogsPage } from "@/pages/admin/AdminAuditLogsPage";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
    },
  },
});

export function App() {
  return (
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <BrowserRouter>
            <Routes>
              <Route path="/login" element={<LoginPage />} />
              <Route path="/login/ticket" element={<TicketLoginPage />} />

              <Route
                element={
                  <RequireAuth>
                    <AppShell />
                  </RequireAuth>
                }
              >
                <Route path="/" element={<DashboardPage />} />
                <Route
                  path="/projects/:projectId"
                  element={<ProjectDetailPage />}
                />
                <Route
                  path="/projects/:projectId/pulls/:prNumber"
                  element={<PullRequestLineagePage />}
                />
                <Route path="/commits" element={<CommitLookupPage />} />
                <Route
                  path="/commits/:commitSha"
                  element={<CommitLineagePage />}
                />
                <Route
                  path="/sessions/:projectId/:sessionId"
                  element={<SessionDetailPage />}
                />

                <Route
                  path="/admin"
                  element={
                    <RequireAdmin>
                      <AdminOverviewPage />
                    </RequireAdmin>
                  }
                />
                <Route
                  path="/admin/groups"
                  element={
                    <RequireAdmin>
                      <AdminGroupsPage />
                    </RequireAdmin>
                  }
                />
                <Route
                  path="/admin/users"
                  element={
                    <RequireAdmin>
                      <AdminUsersPage />
                    </RequireAdmin>
                  }
                />
                <Route
                  path="/admin/security"
                  element={
                    <RequireAdmin>
                      <AdminSecurityPage />
                    </RequireAdmin>
                  }
                />
                <Route
                  path="/admin/audit"
                  element={
                    <RequireAdmin>
                      <AdminAuditLogsPage />
                    </RequireAdmin>
                  }
                />
              </Route>

              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </BrowserRouter>
        </AuthProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}
