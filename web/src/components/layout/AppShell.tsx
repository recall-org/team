import { useState, type FormEvent } from "react";
import { Link, NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  Activity,
  FolderGit2,
  GitCommitHorizontal,
  LayoutDashboard,
  LogOut,
  Menu,
  Monitor,
  Moon,
  ScrollText,
  Search,
  ShieldCheck,
  Sun,
  Users,
  X,
} from "lucide-react";
import { useAuth } from "@/lib/auth";
import { useTheme, type ThemeMode } from "@/lib/theme";
import { isValidCommitSha } from "@/lib/format";
import { BrandMark } from "@/components/BrandMark";
import { RolePill } from "@/components/ui/StatusPill";

interface NavItem {
  to: string;
  label: string;
  icon: typeof LayoutDashboard;
  end?: boolean;
}

const WORKSPACE_NAV: NavItem[] = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/commits", label: "Commit Lookup", icon: GitCommitHorizontal },
];

const ADMIN_NAV: NavItem[] = [
  { to: "/admin", label: "Overview", icon: Activity, end: true },
  { to: "/admin/groups", label: "Groups & Access", icon: FolderGit2 },
  { to: "/admin/users", label: "Users & Invites", icon: Users },
  { to: "/admin/security", label: "Security", icon: ShieldCheck },
  { to: "/admin/audit", label: "Read Audit Logs", icon: ScrollText },
];

export function AppShell() {
  const { session, isAdmin, signOut } = useAuth();
  const { mode, setMode } = useTheme();
  const navigate = useNavigate();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [quickInput, setQuickInput] = useState("");
  const [signingOut, setSigningOut] = useState(false);

  const handleQuickSubmit = (e: FormEvent) => {
    e.preventDefault();
    const val = quickInput.trim();
    if (!val) {
      return;
    }
    if (isValidCommitSha(val)) {
      navigate(`/commits/${encodeURIComponent(val)}`);
    } else {
      navigate(`/?q=${encodeURIComponent(val)}`);
    }
    setQuickInput("");
  };

  const handleSignOut = async () => {
    setSigningOut(true);
    try {
      await signOut();
      navigate("/login", { replace: true });
    } finally {
      setSigningOut(false);
    }
  };

  const renderNavLinks = (items: NavItem[]) =>
    items.map((item) => {
      const Icon = item.icon;
      return (
        <NavLink
          key={item.to}
          to={item.to}
          end={item.end}
          onClick={() => setMobileNavOpen(false)}
          className="flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13px] font-medium transition-colors duration-150"
          style={({ isActive }) => ({
            backgroundColor: isActive ? "var(--accent-soft)" : "transparent",
            color: isActive ? "var(--accent)" : "var(--fg-secondary)",
          })}
        >
          <Icon size={15} className="shrink-0" />
          <span>{item.label}</span>
        </NavLink>
      );
    });

  const sidebarContent = (
    <div className="flex h-full flex-col">
      <div
        className="flex h-12 items-center justify-between border-b px-4"
        style={{ borderColor: "var(--border)" }}
      >
        <Link
          to="/"
          onClick={() => setMobileNavOpen(false)}
          className="flex items-center gap-2 font-semibold tracking-[-0.02em] no-underline"
          style={{ color: "var(--fg-primary)" }}
        >
          <span style={{ color: "var(--accent)" }}>
            <BrandMark size={19} />
          </span>
          <span className="text-[14px]">Recall Team</span>
        </Link>
        <button
          type="button"
          onClick={() => setMobileNavOpen(false)}
          aria-label="Close navigation"
          className="rounded p-1 lg:hidden"
          style={{ color: "var(--fg-muted)" }}
        >
          <X size={16} />
        </button>
      </div>

      {session && (
        <div
          className="border-b px-4 py-2.5"
          style={{ borderColor: "var(--border)" }}
        >
          <div
            className="truncate text-[12.5px] font-medium"
            style={{ color: "var(--fg-primary)" }}
          >
            {session.user.tenant_name}
          </div>
          <div
            className="font-mono-code truncate text-[11px]"
            style={{ color: "var(--fg-muted)" }}
          >
            {session.user.tenant_id}
          </div>
        </div>
      )}

      <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-3">
        <div>
          <div
            className="mb-1.5 px-2.5 text-[11px] font-semibold uppercase tracking-[0.05em]"
            style={{ color: "var(--fg-muted)" }}
          >
            Workspace
          </div>
          <div className="space-y-0.5">{renderNavLinks(WORKSPACE_NAV)}</div>
        </div>

        {isAdmin && (
          <div>
            <div
              className="mb-1.5 px-2.5 text-[11px] font-semibold uppercase tracking-[0.05em]"
              style={{ color: "var(--fg-muted)" }}
            >
              Admin Console
            </div>
            <div className="space-y-0.5">{renderNavLinks(ADMIN_NAV)}</div>
          </div>
        )}
      </nav>

      {session && (
        <div
          className="border-t p-3 space-y-2.5"
          style={{ borderColor: "var(--border)" }}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="min-w-0">
              <div
                className="truncate text-[12.5px] font-medium"
                style={{ color: "var(--fg-primary)" }}
              >
                {session.user.email}
              </div>
            </div>
            <RolePill
              role={
                session.user.tenant_role ?? (isAdmin ? "owner" : "member")
              }
            />
          </div>
          <button
            type="button"
            onClick={handleSignOut}
            disabled={signingOut}
            className="flex w-full items-center justify-center gap-1.5 rounded-md border px-2.5 py-1.5 text-[12.5px] font-medium cursor-pointer transition-colors hover:opacity-85 disabled:opacity-50"
            style={{
              backgroundColor: "var(--bg-surface)",
              borderColor: "var(--border-strong)",
              color: "var(--fg-secondary)",
            }}
          >
            <LogOut size={13} />
            <span>{signingOut ? "Signing out..." : "Sign out"}</span>
          </button>
        </div>
      )}
    </div>
  );

  const themeOptions: { value: ThemeMode; label: string; icon: typeof Sun }[] = [
    { value: "light", label: "Light theme", icon: Sun },
    { value: "dark", label: "Dark theme", icon: Moon },
    { value: "system", label: "System theme", icon: Monitor },
  ];

  return (
    <div
      className="flex min-h-screen"
      style={{ backgroundColor: "var(--bg-canvas)", color: "var(--fg-primary)" }}
    >
      <aside
        className="hidden lg:fixed lg:inset-y-0 lg:left-0 lg:flex lg:w-[236px] lg:flex-col border-r"
        style={{
          backgroundColor: "var(--bg-subtle)",
          borderColor: "var(--border)",
        }}
      >
        {sidebarContent}
      </aside>

      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/50"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside
            className="relative z-50 flex w-[256px] flex-col border-r"
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border)",
            }}
          >
            {sidebarContent}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col lg:pl-[236px]">
        <header
          className="sticky top-0 z-20 flex h-12 items-center justify-between gap-3 border-b px-4"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderColor: "var(--border)",
          }}
        >
          <div className="flex min-w-0 flex-1 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="rounded-md p-1.5 lg:hidden"
              style={{ color: "var(--fg-secondary)" }}
            >
              <Menu size={17} />
            </button>

            <form
              onSubmit={handleQuickSubmit}
              className="relative flex w-full max-w-md items-center"
            >
              <Search
                size={14}
                className="pointer-events-none absolute left-2.5"
                style={{ color: "var(--fg-muted)" }}
              />
              <input
                type="text"
                value={quickInput}
                onChange={(e) => setQuickInput(e.target.value)}
                placeholder="Search sessions, files, or commit hash..."
                className="console-input h-8 pl-8 pr-3 text-[12.5px]"
                aria-label="Quick search or commit hash lookup"
              />
            </form>
          </div>

          <div
            className="inline-flex items-center rounded-md border p-0.5"
            role="group"
            aria-label="Theme switcher"
            style={{
              backgroundColor: "var(--bg-subtle)",
              borderColor: "var(--border)",
            }}
          >
            {themeOptions.map((opt) => {
              const Icon = opt.icon;
              const active = mode === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setMode(opt.value)}
                  title={opt.label}
                  aria-label={opt.label}
                  aria-pressed={active}
                  className="inline-flex h-6 w-6 items-center justify-center rounded cursor-pointer transition-colors"
                  style={{
                    backgroundColor: active
                      ? "var(--bg-surface)"
                      : "transparent",
                    color: active ? "var(--fg-primary)" : "var(--fg-muted)",
                  }}
                >
                  <Icon size={13} />
                </button>
              );
            })}
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1200px] flex-1 px-4 py-6 sm:px-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
