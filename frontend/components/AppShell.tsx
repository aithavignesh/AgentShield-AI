"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  Bell,
  Bot,
  Boxes,
  CheckSquare,
  ChevronRight,
  Code2,
  Cpu,
  FileSearch,
  GitBranch,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plug,
  Radio,
  Search,
  Settings,
  ShieldAlert,
  Siren,
  Sliders,
  Sun,
  User as UserIcon,
  Wrench,
  X,
} from "lucide-react";
import { BackendConnectivityBanner } from "@/components/BackendConnectivityBanner";
import { AgentShieldLogo } from "@/components/ui/AgentShieldLogo";
import { DecisionBadge } from "@/components/ui/primitives";
import {
  apiFetch,
  BackendHealthStatus,
  clearAuthSession,
  getAuthToken,
  pingBackendHealth,
} from "@/services/api";
import { NotificationAlertItem, User } from "@/types";

interface NavItem {
  href: string;
  label: string;
  section: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: "Operations",
    items: [
      { href: "/dashboard", label: "Overview", section: "Operations", icon: LayoutDashboard },
      { href: "/integrations", label: "Agent Integrations", section: "Operations", icon: Plug },
      { href: "/connected-agents", label: "Connected Agents", section: "Operations", icon: Cpu },
      { href: "/live-monitor", label: "Live Monitoring", section: "Operations", icon: Radio },
      { href: "/traces", label: "Execution Traces", section: "Operations", icon: Activity },
      { href: "/incidents", label: "Security Incidents", section: "Operations", icon: Siren },
    ],
  },
  {
    title: "Governance & Security",
    items: [
      { href: "/tool-inventory", label: "Tool Inventory", section: "Governance", icon: Wrench },
      { href: "/policies", label: "Security Policies", section: "Governance", icon: Sliders },
      { href: "/approvals", label: "Approval Center", section: "Governance", icon: CheckSquare },
      { href: "/provenance", label: "Provenance Explorer", section: "Governance", icon: GitBranch },
      { href: "/audit", label: "Audit Logs", section: "Governance", icon: FileSearch },
    ],
  },
  {
    title: "Platform & Account",
    items: [
      { href: "/developer-portal", label: "Developer Portal", section: "Platform", icon: Code2 },
      { href: "/connected-services", label: "Data Connectors", section: "Platform", icon: Link2 },
      { href: "/playground", label: "Agent Playground", section: "Platform", icon: Bot },
      { href: "/attack-lab", label: "Attack Simulation Lab", section: "Platform", icon: ShieldAlert },
      { href: "/profile", label: "User Profile", section: "Account", icon: UserIcon },
      { href: "/settings", label: "Settings", section: "Account", icon: Settings },
    ],
  },
];

const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

export function AppShell({
  title,
  subtitle,
  actions,
  children,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [dark, setDark] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchFocused, setSearchFocused] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    const token = getAuthToken();
    if (!token) {
      router.replace("/login");
      return;
    }
    const rawUser = localStorage.getItem("agentshield_user");
    if (rawUser) {
      try {
        setUser(JSON.parse(rawUser));
      } catch {
        setUser(null);
      }
    }
    const savedCollapse = localStorage.getItem("agentshield_sidebar_collapsed");
    if (savedCollapse === "true") setCollapsed(true);

    const savedTheme = localStorage.getItem("agentshield_theme");
    if (savedTheme === "light") {
      document.documentElement.classList.remove("dark");
      setDark(false);
    } else {
      document.documentElement.classList.add("dark");
      setDark(true);
    }
    setReady(true);
  }, [router]);

  const backendHealthQuery = useQuery<BackendHealthStatus>({
    queryKey: ["shell-backend-ping"],
    queryFn: () => pingBackendHealth(5000),
    enabled: ready,
    refetchInterval: 30000,
    retry: false,
  });

  const gatewayHealth = useQuery<{
    status: string;
    fail_closed: boolean;
    active_policy_version?: number;
  }>({
    queryKey: ["shell-gateway-health"],
    queryFn: () => apiFetch("/api/v2/gateway/health"),
    enabled: ready,
    refetchInterval: 30000,
    retry: 1,
  });

  const notificationsQuery = useQuery<{
    total: number;
    items: NotificationAlertItem[];
  }>({
    queryKey: ["shell-notifications"],
    queryFn: () => apiFetch("/api/v3/notifications"),
    enabled: ready,
    refetchInterval: 20000,
  });

  const toggleCollapse = () => {
    const next = !collapsed;
    setCollapsed(next);
    localStorage.setItem("agentshield_sidebar_collapsed", String(next));
  };

  const toggleTheme = () => {
    const next = !dark;
    setDark(next);
    if (next) {
      document.documentElement.classList.add("dark");
      localStorage.setItem("agentshield_theme", "dark");
    } else {
      document.documentElement.classList.remove("dark");
      localStorage.setItem("agentshield_theme", "light");
    }
  };

  const handleLogout = () => {
    clearAuthSession();
    router.push("/login");
  };

  const activeNav = useMemo(
    () =>
      ALL_NAV_ITEMS.find(
        (item) => pathname === item.href || pathname.startsWith(`${item.href}/`)
      ),
    [pathname]
  );

  const searchResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [];
    return ALL_NAV_ITEMS.filter(
      (i) =>
        i.label.toLowerCase().includes(q) || i.section.toLowerCase().includes(q)
    ).slice(0, 8);
  }, [searchQuery]);

  if (!ready) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas text-xs text-muted">
        Initializing AgentShield Security Console...
      </div>
    );
  }

  const notifications = notificationsQuery.data?.items || [];

  return (
    <div className="flex min-h-screen bg-canvas text-foreground">
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Enterprise Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex flex-col border-r border-border bg-surface transition-all duration-150 lg:static ${
          collapsed ? "w-16" : "w-64"
        } ${mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"}`}
      >
        {/* Top Brand Row */}
        <div className="flex h-14 items-center justify-between border-b border-border px-3.5">
          <Link href="/dashboard" className="flex min-w-0 items-center">
            <AgentShieldLogo
              compact={collapsed}
              size="md"
              subtitle={collapsed ? undefined : "Runtime Security"}
            />
          </Link>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="rounded p-1 text-muted hover:text-foreground lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Workspace Selector Indicator */}
        {!collapsed && (
          <div className="border-b border-border px-3.5 py-2">
            <div className="flex items-center justify-between rounded-lg border border-border bg-surface-subtle px-2.5 py-1.5 text-[11px]">
              <span className="flex items-center gap-1.5 font-medium text-foreground">
                <Boxes className="h-3.5 w-3.5 text-[#17C8D4]" />
                Default Workspace
              </span>
              <span className="rounded bg-[#356DF3]/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#356DF3] dark:text-[#60a5fa]">
                v3.0
              </span>
            </div>
          </div>
        )}

        {/* Nav Groups */}
        <nav
          className="flex-1 space-y-5 overflow-y-auto px-2.5 py-3.5"
          aria-label="Main navigation"
        >
          {NAV_GROUPS.map((group) => (
            <div key={group.title}>
              {!collapsed && (
                <p className="mb-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-wider text-subtle">
                  {group.title}
                </p>
              )}
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active =
                    pathname === item.href ||
                    pathname.startsWith(`${item.href}/`);
                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      onClick={() => setMobileOpen(false)}
                      title={collapsed ? item.label : undefined}
                      className={`group flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] font-medium transition-all ${
                        active
                          ? "bg-[#356DF3]/12 text-[#356DF3] shadow-[inset_2px_0_0_0_#356DF3] dark:bg-[#356DF3]/18 dark:text-[#60a5fa]"
                          : "text-muted hover:bg-surface-subtle hover:text-foreground"
                      }`}
                    >
                      <Icon
                        className={`h-4 w-4 shrink-0 transition-colors ${
                          active
                            ? "text-[#356DF3] dark:text-[#17C8D4]"
                            : "text-subtle group-hover:text-foreground"
                        }`}
                      />
                      {!collapsed && <span className="truncate">{item.label}</span>}
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {/* User Profile & Sidebar Footer */}
        <div className="border-t border-border p-2.5">
          {!collapsed && user && (
            <Link
              href="/profile"
              onClick={() => setMobileOpen(false)}
              className="mb-2 block rounded-lg border border-border bg-surface-subtle px-2.5 py-2 transition-colors hover:border-[#356DF3]/40"
            >
              <div className="flex items-center justify-between gap-2">
                <p className="truncate text-xs font-semibold text-foreground">
                  {user.full_name}
                </p>
                <span className="shrink-0 rounded bg-[#7957E8]/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-[#7957E8] dark:text-[#a78bfa]">
                  {user.role}
                </span>
              </div>
              <p className="mt-0.5 truncate text-[11px] text-muted">{user.email}</p>
            </Link>
          )}

          <div className={`flex items-center gap-1.5 ${collapsed ? "flex-col" : ""}`}>
            <button
              type="button"
              onClick={handleLogout}
              title="Sign Out"
              className="flex h-8 flex-1 items-center justify-center gap-1.5 rounded-md border border-border bg-surface px-2 text-xs font-medium text-muted hover:bg-surface-subtle hover:text-foreground"
            >
              <LogOut className="h-3.5 w-3.5 shrink-0" />
              {!collapsed && <span>Sign Out</span>}
            </button>
            <button
              type="button"
              onClick={toggleCollapse}
              title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              className="hidden h-8 w-8 shrink-0 items-center justify-center rounded-md border border-border bg-surface text-muted hover:bg-surface-subtle hover:text-foreground lg:inline-flex"
            >
              {collapsed ? (
                <PanelLeftOpen className="h-3.5 w-3.5" />
              ) : (
                <PanelLeftClose className="h-3.5 w-3.5" />
              )}
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Utility Header */}
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-4 border-b border-border bg-surface/95 px-4 backdrop-blur lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-border text-muted hover:bg-surface-subtle lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>

            <div className="flex min-w-0 items-center gap-1.5 text-xs">
              <Link href="/dashboard" className="hidden text-muted hover:text-foreground sm:inline">
                AgentShield
              </Link>
              {activeNav && (
                <>
                  <ChevronRight className="hidden h-3.5 w-3.5 text-subtle sm:inline" />
                  <span className="hidden text-muted sm:inline">{activeNav.section}</span>
                  <ChevronRight className="hidden h-3.5 w-3.5 text-subtle sm:inline" />
                </>
              )}
              <span className="truncate font-semibold text-foreground">{title}</span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Quick Navigation Search */}
            <div className="relative hidden md:block">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-subtle" />
              <input
                type="search"
                value={searchQuery}
                onFocus={() => setSearchFocused(true)}
                onBlur={() => setTimeout(() => setSearchFocused(false), 180)}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Jump to page..."
                aria-label="Jump to page"
                className="h-8 w-44 rounded-md border border-border bg-surface-subtle pl-8 pr-3 text-xs text-foreground placeholder:text-subtle transition-all focus:w-60 focus:border-[#356DF3] focus:outline-none"
              />
              {searchFocused && searchResults.length > 0 && (
                <div className="absolute right-0 mt-1.5 w-64 rounded-lg border border-border bg-surface py-1 shadow-xl">
                  {searchResults.map((res) => (
                    <button
                      key={res.href}
                      type="button"
                      onMouseDown={() => {
                        setSearchQuery("");
                        router.push(res.href);
                      }}
                      className="flex w-full items-center justify-between px-3 py-1.5 text-left text-xs hover:bg-surface-subtle"
                    >
                      <span className="font-medium text-foreground">{res.label}</span>
                      <span className="text-[11px] text-subtle">{res.section}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Real Backend + Gateway Health Status Pill */}
            <Link
              href="/settings"
              title={
                backendHealthQuery.data?.apiUrl
                  ? `API: ${backendHealthQuery.data.apiUrl} (${backendHealthQuery.data.latencyMs}ms)`
                  : "Backend Health"
              }
              className="hidden items-center gap-1.5 rounded-md border border-border bg-surface-subtle px-2.5 py-1 text-[11px] font-medium text-foreground hover:border-border-strong sm:inline-flex"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  backendHealthQuery.data?.healthy && gatewayHealth.data?.status === "HEALTHY"
                    ? "bg-[#16A34A]"
                    : backendHealthQuery.data?.healthy === false || gatewayHealth.isError
                      ? "bg-[#DC2626]"
                      : "bg-[#D97706]"
                }`}
              />
              <span className="tabular-nums">
                {backendHealthQuery.data?.healthy
                  ? `Gateway · ${backendHealthQuery.data.latencyMs}ms`
                  : backendHealthQuery.data?.healthy === false
                    ? "API Offline"
                    : "Connecting..."}
              </span>
            </Link>

            {/* Notifications Bell Popover */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setNotifOpen((o) => !o)}
                aria-label="Security notifications"
                className="relative inline-flex h-8 w-8 items-center justify-center rounded-md border border-border bg-surface-subtle text-muted hover:text-foreground"
              >
                <Bell className="h-3.5 w-3.5" />
                {notifications.length > 0 && (
                  <span className="absolute -right-1 -top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-[#356DF3] px-1 text-[9px] font-bold text-white">
                    {notifications.length > 9 ? "9+" : notifications.length}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-xl border border-border bg-surface shadow-xl">
                  <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
                    <span className="text-xs font-semibold text-foreground">
                      Security Notifications
                    </span>
                    <Link
                      href="/settings"
                      onClick={() => setNotifOpen(false)}
                      className="text-[11px] font-medium text-[#356DF3] hover:underline"
                    >
                      Preferences
                    </Link>
                  </div>
                  <div className="max-h-80 overflow-y-auto divide-y divide-border">
                    {notifications.length === 0 ? (
                      <p className="px-4 py-6 text-center text-xs text-muted">
                        No active alerts matching your preferences.
                      </p>
                    ) : (
                      notifications.slice(0, 8).map((n) => (
                        <Link
                          key={n.id}
                          href={n.href}
                          onClick={() => setNotifOpen(false)}
                          className="block px-3.5 py-2.5 hover:bg-surface-subtle"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate text-xs font-semibold text-foreground">
                              {n.title}
                            </span>
                            <DecisionBadge decision={n.severity} />
                          </div>
                          <p className="mt-1 line-clamp-2 text-[11px] text-muted">
                            {n.message}
                          </p>
                        </Link>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* Theme Toggle */}
            <button
              type="button"
              onClick={toggleTheme}
              title={dark ? "Switch to Light theme" : "Switch to Dark theme"}
              aria-label="Toggle color theme"
              className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-border bg-surface-subtle text-muted hover:text-foreground"
            >
              {dark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            </button>
          </div>
        </header>

        {/* Backend Unreachable Diagnostic Banner */}
        <BackendConnectivityBanner
          health={backendHealthQuery.data ?? null}
          checking={backendHealthQuery.isFetching}
          onRetry={() => {
            backendHealthQuery.refetch();
            gatewayHealth.refetch();
          }}
        />

        {/* Page Title Strip */}
        <div className="border-b border-border bg-surface/60 px-4 py-4 lg:px-6">
          <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-4">
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-foreground">
                {title}
              </h1>
              {subtitle && (
                <p className="mt-0.5 text-xs text-muted">{subtitle}</p>
              )}
            </div>
            {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
          </div>
        </div>

        {/* Page Content */}
        <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 lg:px-6">
          {children}
        </main>
      </div>
    </div>
  );
}
