"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  BarChart3,
  Bell,
  Boxes,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Cpu,
  FileSearch,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Plug,
  Plus,
  Radar,
  Search,
  Settings,
  ShieldAlert,
  Siren,
  Sliders,
  Sun,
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
  setAuthSession,
} from "@/services/api";
import { NotificationAlertItem, OrganizationSummary, User } from "@/types";

interface NavItem {
  href: string;
  label: string;
  section: string;
  icon: React.ComponentType<{ className?: string }>;
  matchPrefixes?: string[];
  requiredPermission?: string;
}

const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: "Core SOC",
    items: [
      { href: "/dashboard", label: "Overview", section: "Core SOC", icon: LayoutDashboard },
      { href: "/threat-intelligence", label: "Threat Intelligence", section: "Core SOC", icon: Radar },
      { href: "/behavioral-analytics", label: "Behavioral Analytics", section: "Core SOC", icon: Activity },
      {
        href: "/security-operations",
        label: "Security Operations",
        section: "Core SOC",
        icon: Siren,
        matchPrefixes: ["/live-monitor", "/incidents", "/traces"],
      },
    ],
  },
  {
    title: "Agents & Policy",
    items: [
      {
        href: "/connected-agents",
        label: "Agent Management",
        section: "Agents & Policy",
        icon: Cpu,
        matchPrefixes: ["/tool-inventory"],
      },
      { href: "/policies", label: "Policy Center", section: "Agents & Policy", icon: Sliders },
      { href: "/approvals", label: "Approvals", section: "Agents & Policy", icon: CheckSquare },
      {
        href: "/attack-lab",
        label: "Attack Lab",
        section: "Agents & Policy",
        icon: ShieldAlert,
        matchPrefixes: ["/playground"],
      },
    ],
  },
  {
    title: "Governance & Platform",
    items: [
      {
        href: "/audit",
        label: "Activity & Audit",
        section: "Governance",
        icon: FileSearch,
        matchPrefixes: ["/provenance"],
      },
      { href: "/organization", label: "Organization", section: "Governance", icon: Network },
      {
        href: "/integrations",
        label: "Integrations",
        section: "Platform",
        icon: Plug,
        matchPrefixes: ["/connectors", "/connected-services", "/developer-portal"],
      },
      { href: "/reports", label: "Reports & Analytics", section: "Platform", icon: BarChart3 },
      {
        href: "/settings",
        label: "Settings",
        section: "Account",
        icon: Settings,
        matchPrefixes: ["/profile"],
      },
    ],
  },
];

const QUICK_JUMP_EXTRAS: Array<{ href: string; label: string; section: string }> = [
  { href: "/live-monitor", label: "Live Event Stream", section: "Security Operations" },
  { href: "/incidents", label: "Security Incidents", section: "Security Operations" },
  { href: "/traces", label: "Execution Traces", section: "Security Operations" },
  { href: "/tool-inventory", label: "Tool Inventory", section: "Agent Management" },
  { href: "/playground", label: "Agent Playground", section: "Attack Lab" },
  { href: "/provenance", label: "Provenance Explorer", section: "Activity & Audit" },
  { href: "/connectors", label: "Connect AI Tools (MCP / Platforms)", section: "Integrations" },
  { href: "/connected-services", label: "Connected Services", section: "Integrations" },
  { href: "/developer-portal", label: "Developer Portal", section: "Integrations" },
  { href: "/profile", label: "User Profile & Security", section: "Settings" },
];

const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

function isNavItemActive(item: NavItem, pathname: string): boolean {
  if (pathname === item.href || pathname.startsWith(`${item.href}/`)) return true;
  return (item.matchPrefixes || []).some(
    (pref) => pathname === pref || pathname.startsWith(`${pref}/`)
  );
}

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
  const queryClient = useQueryClient();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [dark, setDark] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchFocused, setSearchFocused] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [orgMenuOpen, setOrgMenuOpen] = useState(false);
  const [switchingOrg, setSwitchingOrg] = useState(false);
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
    const onSessionUpdated = () => {
      const updated = localStorage.getItem("agentshield_user");
      if (updated) {
        try {
          setUser(JSON.parse(updated));
        } catch {
          // ignore malformed user cache
        }
      }
    };
    window.addEventListener("agentshield-session-updated", onSessionUpdated);
    const savedCollapse = localStorage.getItem("agentshield_sidebar_collapsed");
    if (savedCollapse === "true") setCollapsed(true);

    const savedTheme = localStorage.getItem("agentshield_theme");
    if (savedTheme === "dark") {
      document.documentElement.classList.add("dark");
      setDark(true);
    } else {
      document.documentElement.classList.remove("dark");
      setDark(false);
    }
    setReady(true);
    return () => {
      window.removeEventListener("agentshield-session-updated", onSessionUpdated);
    };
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
    queryKey: ["shell-notifications", user?.organization_id],
    queryFn: () => apiFetch("/api/v3/notifications"),
    enabled: ready,
    refetchInterval: 20000,
  });

  const myOrgsQuery = useQuery<{
    active_organization_id: string | null;
    items: OrganizationSummary[];
  }>({
    queryKey: ["shell-my-organizations", user?.id],
    queryFn: () => apiFetch("/api/org/my-organizations"),
    enabled: ready,
    refetchInterval: 60000,
  });

  const handleSwitchOrganization = async (orgId: string) => {
    if (switchingOrg || orgId === user?.organization_id) {
      setOrgMenuOpen(false);
      return;
    }
    setSwitchingOrg(true);
    try {
      const res = await apiFetch<{
        active_organization_id: string;
        access_token: string;
        user: User;
      }>("/api/org/switch", {
        method: "POST",
        body: JSON.stringify({ organization_id: orgId }),
      });
      setAuthSession(res.access_token, res.user);
      setUser(res.user);
      setOrgMenuOpen(false);
      await queryClient.invalidateQueries();
    } catch {
      setOrgMenuOpen(false);
    } finally {
      setSwitchingOrg(false);
    }
  };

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

  const handleLogout = async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch {
      // Ignore network/401 on client sign-out
    }
    clearAuthSession();
    router.push("/login");
  };

  const activeNav = useMemo(
    () => ALL_NAV_ITEMS.find((item) => isNavItemActive(item, pathname)),
    [pathname]
  );

  const searchResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [];
    const combined = [
      ...ALL_NAV_ITEMS.map((i) => ({ href: i.href, label: i.label, section: i.section })),
      ...QUICK_JUMP_EXTRAS,
    ];
    return combined
      .filter(
        (i) =>
          i.label.toLowerCase().includes(q) || i.section.toLowerCase().includes(q)
      )
      .slice(0, 8);
  }, [searchQuery]);

  if (!ready) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas text-xs text-muted">
        Loading AgentShield Security Console...
      </div>
    );
  }

  const notifications = notificationsQuery.data?.items || [];

  return (
    <div className="flex min-h-screen bg-canvas text-foreground">
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/40 lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Clean White / Obsidian Collapsible Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex flex-col border-r border-border bg-surface transition-all duration-150 lg:static ${
          collapsed ? "w-16" : "w-64"
        } ${mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"}`}
      >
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

        {!collapsed && (
          <div className="relative border-b border-border px-3.5 py-2.5">
            <button
              type="button"
              onClick={() => setOrgMenuOpen((o) => !o)}
              disabled={switchingOrg}
              aria-label="Switch organization workspace"
              className="flex w-full items-center justify-between gap-2 rounded-lg border border-border bg-surface-subtle px-2.5 py-1.5 text-left text-[11px] transition-colors hover:border-[#C62828]/50"
            >
              <span className="flex min-w-0 items-center gap-1.5 font-medium text-foreground">
                <Boxes className="h-3.5 w-3.5 shrink-0 text-[#C62828]" />
                <span className="truncate">
                  {user?.organization_name ||
                    myOrgsQuery.data?.items.find((o) => o.id === user?.organization_id)?.name ||
                    "Enterprise Tenant"}
                </span>
              </span>
              <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted" />
            </button>

            {orgMenuOpen && (
              <div className="absolute left-3.5 right-3.5 z-50 mt-1.5 rounded-xl border border-border bg-surface py-1 shadow-xl">
                <p className="px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-subtle">
                  Authorized Tenants
                </p>
                <div className="max-h-48 overflow-y-auto">
                  {(myOrgsQuery.data?.items || user?.organizations || []).map((org) => {
                    const active = org.id === (myOrgsQuery.data?.active_organization_id || user?.organization_id);
                    return (
                      <button
                        key={org.id}
                        type="button"
                        onClick={() => handleSwitchOrganization(org.id)}
                        className={`flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left text-[11px] transition-colors ${
                          active
                            ? "bg-[#FEF2F2] font-semibold text-[#C62828] dark:bg-[#C62828]/20 dark:text-[#fca5a5]"
                            : "text-foreground hover:bg-surface-subtle"
                        }`}
                      >
                        <span className="truncate">{org.name}</span>
                        <span className="shrink-0 font-mono text-[10px] text-muted">
                          {org.role}
                        </span>
                      </button>
                    );
                  })}
                </div>
                <div className="mt-1 border-t border-border pt-1">
                  <Link
                    href="/organization"
                    onClick={() => {
                      setOrgMenuOpen(false);
                      setMobileOpen(false);
                    }}
                    className="flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-medium text-[#C62828] hover:bg-surface-subtle"
                  >
                    <Plus className="h-3 w-3" />
                    Onboard / Manage Organizations
                  </Link>
                </div>
              </div>
            )}
          </div>
        )}

        <nav
          className="flex-1 space-y-5 overflow-y-auto px-2.5 py-3.5"
          aria-label="Main navigation"
        >
          {NAV_GROUPS.map((group) => (
            <div key={group.title}>
              {!collapsed && (
                <p className="mb-1.5 px-2.5 text-[10px] font-bold uppercase tracking-[0.14em] text-subtle">
                  {group.title}
                </p>
              )}
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = isNavItemActive(item, pathname);
                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      onClick={() => setMobileOpen(false)}
                      title={collapsed ? item.label : undefined}
                      className={`group flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] font-medium transition-all ${
                        active
                          ? "bg-[#FEF2F2] font-semibold text-[#C62828] shadow-[inset_3px_0_0_0_#C62828] dark:bg-[#C62828]/16 dark:text-[#fca5a5]"
                          : "text-muted hover:bg-surface-subtle hover:text-foreground"
                      }`}
                    >
                      <Icon
                        className={`h-4 w-4 shrink-0 transition-colors ${
                          active
                            ? "text-[#C62828] dark:text-[#f87171]"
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

        <div className="border-t border-border p-2.5">
          {!collapsed && user && (
            <Link
              href="/profile"
              onClick={() => setMobileOpen(false)}
              className="mb-2 block rounded-lg border border-border bg-surface-subtle px-2.5 py-2 transition-colors hover:border-[#C62828]/40"
            >
              <div className="flex items-center justify-between gap-2">
                <p className="truncate text-xs font-semibold text-foreground">
                  {user.full_name}
                </p>
                <span className="shrink-0 rounded bg-[#FEF2F2] px-1.5 py-0.5 text-[10px] font-bold uppercase text-[#991B1B] dark:bg-[#C62828]/20 dark:text-[#fca5a5]">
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
              className="flex h-8 flex-1 items-center justify-center gap-1.5 rounded-lg border border-border bg-surface px-2 text-xs font-medium text-muted hover:bg-surface-subtle hover:text-foreground"
            >
              <LogOut className="h-3.5 w-3.5 shrink-0" />
              {!collapsed && <span>Sign Out</span>}
            </button>
            <button
              type="button"
              onClick={toggleCollapse}
              title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              className="hidden h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-border bg-surface text-muted hover:bg-surface-subtle hover:text-foreground lg:inline-flex"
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
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-4 border-b border-border bg-surface/95 px-4 backdrop-blur-sm lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-border text-muted hover:bg-surface-subtle lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>

            <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1.5 text-xs">
              <Link href="/dashboard" className="hidden text-muted hover:text-foreground sm:inline">
                AgentShield
              </Link>
              {activeNav && (
                <>
                  <ChevronRight className="hidden h-3.5 w-3.5 text-subtle sm:inline" />
                  <span className="hidden text-muted sm:inline">{activeNav.section}</span>
                  <ChevronRight className="hidden h-3.5 w-3.5 text-subtle sm:inline" />
                  {pathname !== activeNav.href && (
                    <>
                      <Link href={activeNav.href} className="hidden text-muted hover:text-foreground md:inline">
                        {activeNav.label}
                      </Link>
                      <ChevronRight className="hidden h-3.5 w-3.5 text-subtle md:inline" />
                    </>
                  )}
                </>
              )}
              <span className="truncate font-semibold text-foreground">{title}</span>
            </nav>
          </div>

          <div className="flex items-center gap-2">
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
                className="h-8 w-44 rounded-lg border border-border bg-surface-subtle pl-8 pr-3 text-xs text-foreground placeholder:text-subtle transition-all focus:w-60 focus:border-[#C62828] focus:outline-none"
              />
              {searchFocused && searchResults.length > 0 && (
                <div className="absolute right-0 mt-1.5 w-64 rounded-xl border border-border bg-surface py-1 shadow-xl">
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

            <Link
              href="/settings"
              title={
                backendHealthQuery.data?.apiUrl
                  ? `API: ${backendHealthQuery.data.apiUrl} (${backendHealthQuery.data.latencyMs}ms)`
                  : "Backend Health"
              }
              className="hidden items-center gap-1.5 rounded-lg border border-border bg-surface-subtle px-2.5 py-1 text-[11px] font-medium text-foreground hover:border-border-strong sm:inline-flex"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  backendHealthQuery.data?.healthy && gatewayHealth.data?.status === "HEALTHY"
                    ? "bg-[#15803D]"
                    : backendHealthQuery.data?.healthy === false || gatewayHealth.isError
                      ? "bg-[#C62828]"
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

            <div className="relative">
              <button
                type="button"
                onClick={() => setNotifOpen((o) => !o)}
                aria-label="Security notifications"
                className="relative inline-flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-surface-subtle text-muted hover:text-foreground"
              >
                <Bell className="h-3.5 w-3.5" />
                {notifications.length > 0 && (
                  <span className="absolute -right-1 -top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-[#C62828] px-1 text-[9px] font-bold text-white">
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
                      className="text-[11px] font-medium text-[#C62828] hover:underline"
                    >
                      Preferences
                    </Link>
                  </div>
                  <div className="max-h-80 divide-y divide-border overflow-y-auto">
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

            <button
              type="button"
              onClick={toggleTheme}
              title={dark ? "Switch to Light theme" : "Switch to Dark theme"}
              aria-label="Toggle color theme"
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-surface-subtle text-muted hover:text-foreground"
            >
              {dark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            </button>
          </div>
        </header>

        <BackendConnectivityBanner
          health={backendHealthQuery.data ?? null}
          checking={backendHealthQuery.isFetching}
          onRetry={() => {
            backendHealthQuery.refetch();
            gatewayHealth.refetch();
          }}
        />

        <div className="border-b border-border bg-surface/80 px-4 py-4 lg:px-6">
          <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-4">
            <div>
              <h1 className="text-lg font-bold tracking-tight text-foreground">
                {title}
              </h1>
              {subtitle && (
                <p className="mt-0.5 text-xs text-muted">{subtitle}</p>
              )}
            </div>
            {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
          </div>
        </div>

        <main className="mx-auto w-full min-w-0 max-w-[1440px] flex-1 overflow-x-hidden px-4 py-6 lg:px-6">
          {children}
        </main>
      </div>
    </div>
  );
}
