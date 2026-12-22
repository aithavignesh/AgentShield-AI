"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  Cpu,
  Radio,
  Search,
  ShieldAlert,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Card,
  DecisionBadge,
  EmptyState,
  MetricTile,
  SectionHeader,
  TableSkeleton,
} from "@/components/ui/primitives";
import { apiFetch, getAuthToken, getWebSocketBase } from "@/services/api";
import {
  AgentHealthTelemetry,
  GatewayActionTrace,
  SecurityMonitorEvent,
} from "@/types";

export default function LiveMonitorPage() {
  const [categoryFilter, setCategoryFilter] = useState("");
  const [agentFilter, setAgentFilter] = useState("");
  const [sessionFilter, setSessionFilter] = useState("");
  const [search, setSearch] = useState("");
  const [wsConnected, setWsConnected] = useState(false);
  const [streamEvents, setStreamEvents] = useState<SecurityMonitorEvent[]>([]);
  const [drawerItem, setDrawerItem] = useState<{
    kind: "event" | "trace";
    data: SecurityMonitorEvent | GatewayActionTrace;
  } | null>(null);

  const eventsQuery = useQuery<{ total: number; items: SecurityMonitorEvent[] }>({
    queryKey: ["monitor-events", categoryFilter],
    queryFn: () =>
      apiFetch(
        `/api/v2/monitor/events?limit=80${categoryFilter ? `&event_category=${categoryFilter}` : ""}`
      ),
    refetchInterval: 8000,
  });

  const healthQuery = useQuery<{ total: number; items: AgentHealthTelemetry[] }>({
    queryKey: ["v3-agents-health"],
    queryFn: () => apiFetch("/api/v3/agents/health"),
    refetchInterval: 15000,
  });

  const actionsQuery = useQuery<{ total: number; items: GatewayActionTrace[] }>({
    queryKey: ["monitor-actions-timeline", agentFilter],
    queryFn: () =>
      apiFetch(
        `/api/v2/gateway/actions?limit=50${agentFilter ? `&agent_id=${agentFilter}` : ""}`
      ),
    refetchInterval: 8000,
  });

  useEffect(() => {
    const token = getAuthToken();
    const wsUrl = token
      ? `${getWebSocketBase()}/api/v2/monitor/ws?token=${encodeURIComponent(token)}`
      : `${getWebSocketBase()}/api/v2/monitor/ws`;
    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(wsUrl);
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => setWsConnected(false);
      ws.onerror = () => setWsConnected(false);
      ws.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(msg.data) as SecurityMonitorEvent;
          setStreamEvents((prev) => [parsed, ...prev].slice(0, 60));
        } catch {
          // ignore malformed keepalive frame
        }
      };
    } catch {
      setWsConnected(false);
    }
    return () => {
      if (ws && ws.readyState === WebSocket.OPEN) ws.close();
    };
  }, []);

  const events = useMemo(() => {
    const seen = new Set<string>();
    const combined: SecurityMonitorEvent[] = [];
    for (const ev of [...streamEvents, ...(eventsQuery.data?.items || [])]) {
      const key = ev.id || `${ev.event_type}-${ev.created_at}-${ev.title}`;
      if (!seen.has(key)) {
        seen.add(key);
        if (categoryFilter && ev.event_category !== categoryFilter) continue;
        if (agentFilter && ev.agent_id !== agentFilter) continue;
        if (search.trim()) {
          const q = search.toLowerCase();
          if (
            !ev.title.toLowerCase().includes(q) &&
            !ev.summary.toLowerCase().includes(q) &&
            !(ev.action_code || "").toLowerCase().includes(q)
          ) {
            continue;
          }
        }
        combined.push(ev);
      }
    }
    return combined;
  }, [streamEvents, eventsQuery.data, categoryFilter, agentFilter, search]);

  const timeline = useMemo(() => {
    const list = actionsQuery.data?.items || [];
    return list.filter((tr) => {
      if (sessionFilter && tr.session_id !== sessionFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          tr.action_code.toLowerCase().includes(q) ||
          tr.tool_name.toLowerCase().includes(q) ||
          tr.operation.toLowerCase().includes(q) ||
          tr.agent_name.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [actionsQuery.data, sessionFilter, search]);

  const sessionOptions = useMemo(() => {
    const ids = new Set<string>();
    (actionsQuery.data?.items || []).forEach((t) => ids.add(t.session_id));
    return Array.from(ids).slice(0, 20);
  }, [actionsQuery.data]);

  const agents = healthQuery.data?.items || [];
  const activeCount = agents.filter((a) => a.status === "ACTIVE").length;
  const avgLatency =
    timeline.length > 0
      ? Math.round(
          timeline.reduce((acc, a) => acc + (a.latency_ms || 0), 0) / timeline.length
        )
      : 0;
  const threatAlerts = events.filter(
    (e) => e.severity === "CRITICAL" || e.severity === "HIGH"
  ).length;

  return (
    <AppShell
      title="Live Monitoring"
      subtitle="Real-time WebSocket security stream, instrumented Agent Activity Timeline, and observable health telemetry"
      actions={
        <div
          className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium ${
            wsConnected
              ? "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#15803d] dark:text-[#4ade80]"
              : "border-[#D97706]/30 bg-[#D97706]/10 text-[#b45309] dark:text-[#fbbf24]"
          }`}
        >
          {wsConnected ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
          {wsConnected ? "WebSocket Stream Connected" : "Polling Mode (8s)"}
        </div>
      }
    >
      {/* Telemetry Boundary Disclaimer */}
      <div className="mb-5 rounded-xl border border-[#C62828]/25 bg-[#C62828]/6 px-4 py-2.5 text-xs text-foreground dark:bg-[#C62828]/10">
        <strong>Instrumentation Transparency:</strong> Events below reflect genuine gateway-intercepted calls, ingestion scans, and agent lifecycle actions. Internal LLM chain-of-thought or unrouted host process calls are never inferred or fabricated.
      </div>

      {/* KPI Row */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Active Connected Agents"
          value={activeCount}
          sublabel={`${agents.length} total registered`}
          tone="primary"
          loading={healthQuery.isLoading}
          icon={<Cpu className="h-4 w-4" />}
        />
        <MetricTile
          label="Timeline Events"
          value={timeline.length}
          sublabel="Gateway v2 & Playground"
          tone="cyan"
          loading={actionsQuery.isLoading}
          icon={<Activity className="h-4 w-4" />}
        />
        <MetricTile
          label="Avg Gateway Latency"
          value={`${avgLatency} ms`}
          sublabel="Deterministic enforcement"
          tone="success"
          loading={actionsQuery.isLoading}
          icon={<Radio className="h-4 w-4" />}
        />
        <MetricTile
          label="Threat Alerts"
          value={threatAlerts}
          sublabel="HIGH & CRITICAL events"
          tone="danger"
          loading={eventsQuery.isLoading}
          icon={<ShieldAlert className="h-4 w-4" />}
        />
      </div>

      {/* Search & Filter Toolbar */}
      <Card className="mt-5 p-3.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-subtle" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search action code, operation, agent, or summary..."
              className="h-9 w-full rounded-md border border-border bg-surface-subtle pl-8 pr-3 text-xs text-foreground placeholder:text-subtle focus:border-[#C62828] focus:outline-none"
            />
          </div>
          <select
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value)}
            aria-label="Filter by agent"
            className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
          >
            <option value="">All Agents</option>
            {agents.map((ag) => (
              <option key={ag.id} value={ag.id}>
                {ag.name} ({ag.agent_code})
              </option>
            ))}
          </select>
          <select
            value={sessionFilter}
            onChange={(e) => setSessionFilter(e.target.value)}
            aria-label="Filter by session"
            className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
          >
            <option value="">All Sessions</option>
            {sessionOptions.map((sid) => (
              <option key={sid} value={sid}>
                Session {sid.slice(0, 8)}...
              </option>
            ))}
          </select>
        </div>
      </Card>

      <div className="mt-5 grid gap-5 lg:grid-cols-3">
        {/* Left 2 Cols: Event Stream + Agent Activity Timeline */}
        <div className="space-y-5 lg:col-span-2">
          <Card>
            <SectionHeader
              title="Live Security Event Stream"
              description="Click any event to open full Event Detail & Trace Correlation drawer"
              actions={
                <div className="flex flex-wrap gap-1">
                  {[
                    { key: "", label: "All" },
                    { key: "RUNTIME_ACTION_PROTECTION", label: "Runtime" },
                    { key: "CONTENT_MONITORING", label: "Content" },
                    { key: "THREAT_ALERT", label: "Threats" },
                    { key: "AGENT_LIFECYCLE", label: "Lifecycle" },
                  ].map((tab) => (
                    <button
                      key={tab.key || "ALL"}
                      type="button"
                      onClick={() => setCategoryFilter(tab.key)}
                      className={`rounded-md border px-2 py-1 text-[11px] font-medium transition-colors ${
                        categoryFilter === tab.key
                          ? "border-[#C62828]/40 bg-[#C62828]/10 text-[#C62828] dark:text-[#fca5a5]"
                          : "border-border bg-surface-subtle text-muted hover:text-foreground"
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
              }
            />
            <div className="max-h-[380px] divide-y divide-border overflow-y-auto">
              {eventsQuery.isLoading ? (
                <TableSkeleton rows={4} />
              ) : events.length === 0 ? (
                <EmptyState
                  icon={<Radio className="h-5 w-5" />}
                  title="No matching monitoring events"
                  description="Trigger a Playground query, Attack Lab scenario, or external SDK call."
                />
              ) : (
                events.map((ev) => (
                  <button
                    key={ev.id}
                    type="button"
                    onClick={() => setDrawerItem({ kind: "event", data: ev })}
                    className="block w-full px-5 py-3 text-left transition-colors hover:bg-surface-hover"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        <span className="rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-muted">
                          {ev.event_category}
                        </span>
                        <span className="truncate text-xs font-semibold text-foreground">
                          {ev.title}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <DecisionBadge decision={ev.decision || ev.severity} />
                        <span className="text-[11px] text-subtle">
                          {ev.created_at
                            ? new Date(ev.created_at).toLocaleTimeString()
                            : "live"}
                        </span>
                      </div>
                    </div>
                    <p className="mt-1 line-clamp-1 text-xs text-muted">{ev.summary}</p>
                  </button>
                ))
              )}
            </div>
          </Card>

          {/* Detailed Agent Activity Timeline */}
          <Card>
            <SectionHeader
              title="Agent Activity Timeline"
              description="Per-call correlation across Trace ID, Session, Tool, Risk Score, Decision, and Execution Status"
            />
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-border bg-surface-subtle/60 text-[11px] font-medium text-muted">
                    <th className="px-4 py-2.5">Trace ID</th>
                    <th className="px-3 py-2.5">Agent</th>
                    <th className="px-3 py-2.5">Operation</th>
                    <th className="px-3 py-2.5">Risk</th>
                    <th className="px-3 py-2.5">Decision</th>
                    <th className="px-4 py-2.5 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {timeline.slice(0, 12).map((tr) => (
                    <tr
                      key={tr.id}
                      onClick={() => setDrawerItem({ kind: "trace", data: tr })}
                      className="cursor-pointer hover:bg-surface-hover"
                    >
                      <td className="whitespace-nowrap px-4 py-2.5 font-mono font-semibold text-[#C62828] dark:text-[#f87171]">
                        {tr.action_code}
                      </td>
                      <td className="max-w-[140px] truncate px-3 py-2.5 text-foreground">
                        {tr.agent_name}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-muted">
                        {tr.tool_name}.{tr.operation}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-muted">
                        {tr.risk_score != null ? `${Math.round(tr.risk_score * 100)}/100` : "—"}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5">
                        <DecisionBadge decision={tr.decision} />
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-[11px] text-muted">
                        {tr.execution_status}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </div>

        {/* Right Column: Agent Health & Heuristic Baselines */}
        <div className="space-y-5">
          <Card>
            <SectionHeader
              title="Connected Agent Health"
              description="Heartbeat, error rate & observable risk scores"
            />
            <div className="divide-y divide-border">
              {agents.length === 0 ? (
                <p className="p-5 text-center text-xs text-muted">No agents registered.</p>
              ) : (
                agents.slice(0, 8).map((ag) => (
                  <Link
                    key={ag.id}
                    href={`/connected-agents/${ag.id}`}
                    className="block px-4 py-3 hover:bg-surface-hover"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-xs font-semibold text-foreground">
                        {ag.name}
                      </span>
                      <DecisionBadge decision={ag.connection_status} />
                    </div>
                    <div className="mt-1 flex items-center justify-between text-[11px] text-muted">
                      <span className="font-mono">{ag.agent_code}</span>
                      <span>
                        Risk {ag.risk_score}/100 · Err {ag.error_rate_pct}%
                      </span>
                    </div>
                    <p className="mt-1 text-[10px] text-subtle">
                      Baseline (Heuristic): {ag.baseline.status}
                    </p>
                  </Link>
                ))
              )}
            </div>
          </Card>
        </div>
      </div>

      {/* Event / Trace Detail Drawer */}
      {drawerItem && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-[1px]"
          onClick={() => setDrawerItem(null)}
        >
          <div
            className="h-full w-full max-w-lg overflow-y-auto border-l border-border bg-surface p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-border pb-4">
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wider text-[#C62828] dark:text-[#f87171]">
                  {drawerItem.kind === "event" ? "Security Event Detail" : "Trace Correlation Detail"}
                </p>
                <h3 className="mt-0.5 text-sm font-semibold text-foreground">
                  {drawerItem.kind === "event"
                    ? (drawerItem.data as SecurityMonitorEvent).title
                    : `${(drawerItem.data as GatewayActionTrace).action_code} · ${(drawerItem.data as GatewayActionTrace).tool_name}.${(drawerItem.data as GatewayActionTrace).operation}`}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setDrawerItem(null)}
                aria-label="Close drawer"
                className="rounded-md border border-border p-1.5 text-muted hover:text-foreground"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {drawerItem.kind === "event" ? (
              (() => {
                const ev = drawerItem.data as SecurityMonitorEvent;
                return (
                  <div className="mt-4 space-y-4 text-xs">
                    <div className="flex flex-wrap gap-2">
                      <DecisionBadge decision={ev.decision || ev.severity} />
                      <span className="rounded border border-border bg-surface-subtle px-2 py-0.5 font-mono text-[11px] text-muted">
                        {ev.event_category}
                      </span>
                      <span className="rounded border border-border bg-surface-subtle px-2 py-0.5 font-mono text-[11px] text-muted">
                        Source: {ev.source_type}
                      </span>
                    </div>
                    <p className="leading-relaxed text-foreground">{ev.summary}</p>
                    {ev.action_code && (
                      <Link
                        href={`/traces?action=${ev.action_code}`}
                        className="inline-flex items-center gap-1 text-xs font-medium text-[#C62828] hover:underline dark:text-[#f87171]"
                      >
                        Open Full 10-Stage Trace ({ev.action_code}) →
                      </Link>
                    )}
                    <pre className="overflow-x-auto rounded-lg border border-border bg-surface-subtle p-3 font-mono text-[11px] text-muted">
                      {JSON.stringify(ev.metadata || {}, null, 2)}
                    </pre>
                  </div>
                );
              })()
            ) : (
              (() => {
                const tr = drawerItem.data as GatewayActionTrace;
                return (
                  <div className="mt-4 space-y-4 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <DecisionBadge decision={tr.decision} />
                      <span className="rounded border border-border bg-surface-subtle px-2 py-0.5 font-mono text-[11px]">
                        Session: {tr.session_id.slice(0, 12)}
                      </span>
                      <span className="rounded border border-border bg-surface-subtle px-2 py-0.5 font-mono text-[11px]">
                        {Math.round(tr.latency_ms)} ms
                      </span>
                    </div>
                    <p className="leading-relaxed text-foreground">
                      {tr.reason || "Evaluated deterministically by PolicyEngine."}
                    </p>
                    <div>
                      <p className="mb-1 font-semibold text-muted">Instrumentation Boundary</p>
                      <p className="rounded-md border border-border bg-surface-subtle p-2.5 text-[11px] text-muted">
                        Gateway auth, schema validation, security evaluation, and tool execution status are <strong>RECORDED</strong>. Hidden model chain-of-thought is <strong>NOT INSTRUMENTED</strong>.
                      </p>
                    </div>
                    <Link
                      href={`/traces?action=${tr.action_code}`}
                      className="inline-flex items-center gap-1 text-xs font-medium text-[#C62828] hover:underline dark:text-[#f87171]"
                    >
                      Inspect Full Trace Timeline →
                    </Link>
                    <pre className="overflow-x-auto rounded-lg border border-border bg-surface-subtle p-3 font-mono text-[11px] text-muted">
                      {JSON.stringify(tr.arguments, null, 2)}
                    </pre>
                  </div>
                );
              })()
            )}
          </div>
        </div>
      )}
    </AppShell>
  );
}
