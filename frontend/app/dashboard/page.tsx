"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  Ban,
  Bot,
  CheckCircle2,
  Clock,
  Cpu,
  Download,
  FileText,
  Flame,
  RefreshCw,
  ShieldCheck,
  Zap,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  EmptyState,
  MetricTile,
  SectionHeader,
  TableSkeleton,
} from "@/components/ui/primitives";
import { apiFetch, downloadSecurityReport } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { SecurityIncidentItem, V3DashboardResponse } from "@/types";

const DECISION_COLORS: Record<string, string> = {
  ALLOW: "#15803D",
  BLOCK: "#C62828",
  REQUIRE_APPROVAL: "#D97706",
};

const RANGE_OPTIONS = [
  { key: "1h", label: "Last Hour" },
  { key: "24h", label: "Last 24h" },
  { key: "7d", label: "Last 7d" },
  { key: "30d", label: "Last 30d" },
];

export default function DashboardPage() {
  const [range, setRange] = useState<string>("7d");
  const [exporting, setExporting] = useState(false);
  const { toast } = useToast();

  const dashQuery = useQuery<V3DashboardResponse>({
    queryKey: ["v3-dashboard", range],
    queryFn: () => apiFetch(`/api/v3/dashboard?range=${range}`),
    refetchInterval: 20000,
  });

  const incidentsQuery = useQuery<{ total: number; items: SecurityIncidentItem[] }>({
    queryKey: ["v3-dashboard-incidents"],
    queryFn: () => apiFetch("/api/v3/incidents"),
    refetchInterval: 30000,
  });

  const data = dashQuery.data;
  const kpis = data?.kpis;
  const charts = data?.charts;
  const loading = dashQuery.isLoading;
  const recentIncidents = (incidentsQuery.data?.items || []).slice(0, 4);

  const handleExport = async (fmt: "csv" | "html") => {
    setExporting(true);
    try {
      await downloadSecurityReport(range, fmt);
      toast({
        title: `${fmt.toUpperCase()} security report downloaded`,
        description: `Time window: ${range}`,
        kind: "success",
      });
    } catch (err) {
      toast({
        title: "Report export failed",
        description: (err as Error).message,
        kind: "error",
      });
    } finally {
      setExporting(false);
    }
  };

  return (
    <AppShell
      title="Overview"
      subtitle="Real-time security posture, runtime gateway telemetry, agent risk scores, and threat analytics"
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex flex-wrap rounded-lg border border-border bg-surface p-0.5">
            {RANGE_OPTIONS.map((opt) => (
              <button
                key={opt.key}
                type="button"
                onClick={() => setRange(opt.key)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  range === opt.key
                    ? "bg-[#C62828] text-white shadow-xs"
                    : "text-muted hover:text-foreground"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={exporting}
            onClick={() => handleExport("csv")}
          >
            <Download className="h-3.5 w-3.5" />
            CSV Report
          </Button>
          <Button
            variant="secondary"
            size="sm"
            loading={exporting}
            onClick={() => handleExport("html")}
          >
            <FileText className="h-3.5 w-3.5" />
            HTML Report
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              dashQuery.refetch();
              incidentsQuery.refetch();
            }}
            disabled={dashQuery.isFetching}
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${dashQuery.isFetching ? "animate-spin" : ""}`}
            />
            Refresh
          </Button>
        </div>
      }
    >
      {/* Gateway Health & Quick Posture Strip */}
      <Card className="mb-5 px-5 py-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#15803D]/30 bg-[#15803D]/10 px-2.5 py-1 font-semibold text-[#15803D] dark:text-[#4ade80]">
              <span className="h-2 w-2 rounded-full bg-[#15803D] dark:bg-[#4ade80]" />
              Gateway {data?.gateway_health?.status || "ONLINE"}
            </span>
            <span className="text-muted">
              Active Policy:{" "}
              <strong className="text-foreground">
                {data?.gateway_health?.active_policy || "Default Runtime Policy"}
              </strong>{" "}
              (v{data?.gateway_health?.policy_version ?? 1})
            </span>
            <span className="hidden text-subtle sm:inline">|</span>
            <span className="text-muted">
              Enforcement:{" "}
              <strong className="text-foreground">
                {data?.gateway_health?.fail_closed !== false ? "Fail-Closed" : "Custom"}
              </strong>
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Link
              href="/playground"
              className="rounded-md border border-border bg-surface-subtle px-2.5 py-1 font-medium text-foreground transition-colors hover:border-[#C62828]/40 hover:text-[#C62828]"
            >
              Open Playground
            </Link>
            <Link
              href="/attack-lab"
              className="rounded-md border border-border bg-surface-subtle px-2.5 py-1 font-medium text-foreground transition-colors hover:border-[#C62828]/40 hover:text-[#C62828]"
            >
              Run Attack Lab
            </Link>
          </div>
        </div>
      </Card>

      {dashQuery.isError && (
        <div className="mb-5 flex items-center justify-between rounded-lg border border-[#C62828]/30 bg-[#C62828]/10 px-4 py-3 text-xs text-[#991B1B] dark:text-[#fca5a5]">
          <span>
            Failed to load dashboard telemetry: {(dashQuery.error as Error).message}
          </span>
          <Button variant="secondary" size="sm" onClick={() => dashQuery.refetch()}>
            Retry
          </Button>
        </div>
      )}

      {/* 8 Real KPI Cards */}
      <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Registered Agents"
          value={kpis?.registered_agents ?? 0}
          sublabel="External + SDK registered"
          tone="primary"
          loading={loading}
          icon={<Cpu className="h-4 w-4" />}
        />
        <MetricTile
          label="Active Agents"
          value={kpis?.active_agents ?? 0}
          sublabel="Non-revoked status"
          tone="cyan"
          loading={loading}
          icon={<Bot className="h-4 w-4" />}
        />
        <MetricTile
          label="Total Tool Executions"
          value={kpis?.total_executions ?? 0}
          sublabel={`${kpis?.avg_latency_ms ?? 0} ms avg latency`}
          tone="violet"
          loading={loading}
          icon={<Zap className="h-4 w-4" />}
        />
        <MetricTile
          label="Blocked Actions"
          value={kpis?.blocked_actions ?? 0}
          sublabel={`${kpis?.allowed_actions ?? 0} allowed`}
          tone="danger"
          loading={loading}
          icon={<Ban className="h-4 w-4" />}
        />
        <MetricTile
          label="Pending Approvals"
          value={kpis?.pending_approvals ?? 0}
          sublabel="Human review queue"
          tone="warning"
          loading={loading}
          icon={<Clock className="h-4 w-4" />}
        />
        <MetricTile
          label="Security Threats"
          value={kpis?.threats_detected ?? 0}
          sublabel="Injections & policy blocks"
          tone="danger"
          loading={loading}
          icon={<AlertTriangle className="h-4 w-4" />}
        />
        <MetricTile
          label="High-Risk Events"
          value={kpis?.high_risk_events ?? 0}
          sublabel="HIGH & CRITICAL severity"
          tone="warning"
          loading={loading}
          icon={<Flame className="h-4 w-4" />}
        />
        <MetricTile
          label="Gateway Availability"
          value={`${kpis?.gateway_availability_pct ?? 100}%`}
          sublabel={`Fail-closed · v${data?.gateway_health.policy_version ?? 1}`}
          tone="success"
          loading={loading}
          icon={<ShieldCheck className="h-4 w-4" />}
        />
      </div>

      {/* Primary Charts Row */}
      <div className="mt-5 grid gap-5 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <SectionHeader
            title="Security Events Over Time"
            description={`Time-windowed runtime decisions (${range}) across internal and external agents`}
          />
          <div className="h-72 p-4">
            {loading ? (
              <TableSkeleton rows={4} />
            ) : !charts?.events_over_time?.length ? (
              <EmptyState
                icon={<Activity className="h-5 w-5" />}
                title="No events in selected window"
                description="Run a workflow in Agent Playground, Attack Lab, or an external SDK agent to populate time-series metrics."
              />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={charts.events_over_time}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border-default)" vertical={false} />
                  <XAxis dataKey="bucket" tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "var(--bg-surface)",
                      borderColor: "var(--border-default)",
                      fontSize: 12,
                      borderRadius: 8,
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="ALLOW"
                    stackId="1"
                    stroke="#15803D"
                    fill="#15803D"
                    fillOpacity={0.22}
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="BLOCK"
                    stackId="1"
                    stroke="#C62828"
                    fill="#C62828"
                    fillOpacity={0.24}
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="REQUIRE_APPROVAL"
                    stackId="1"
                    stroke="#D97706"
                    fill="#D97706"
                    fillOpacity={0.22}
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </Card>

        <Card>
          <SectionHeader
            title="Decision Distribution"
            description="Allowed vs Blocked vs Approval-Required"
          />
          <div className="p-4">
            <div className="h-48">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={(charts?.decision_distribution || []).filter((d) => d.value > 0)}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={48}
                    outerRadius={76}
                    paddingAngle={2}
                    isAnimationActive={false}
                  >
                    {(charts?.decision_distribution || [])
                      .filter((d) => d.value > 0)
                      .map((entry) => (
                        <Cell
                          key={entry.name}
                          fill={DECISION_COLORS[entry.name] || "#C62828"}
                        />
                      ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "var(--bg-surface)",
                      borderColor: "var(--border-default)",
                      fontSize: 12,
                      borderRadius: 8,
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="grid grid-cols-3 gap-2 pt-2">
              {(charts?.decision_distribution || []).map((item) => (
                <div
                  key={item.name}
                  className="rounded-lg border border-border bg-surface-subtle px-2.5 py-2 text-center"
                >
                  <p className="truncate text-[10px] font-semibold text-muted" title={item.name}>
                    {item.name === "REQUIRE_APPROVAL" ? "APPROVAL REQ" : item.name}
                  </p>
                  <p className="mt-0.5 tabular-nums text-sm font-bold text-foreground">
                    {item.value}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </Card>
      </div>

      {/* Secondary Charts Row */}
      <div className="mt-5 grid gap-5 lg:grid-cols-3">
        <Card>
          <SectionHeader
            title="Tool Usage Distribution"
            description="Intercepted calls by registered tool surface"
          />
          <div className="h-56 p-4">
            {!charts?.tool_usage?.length ? (
              <p className="py-12 text-center text-xs text-muted">No tool calls recorded.</p>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.tool_usage}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border-default)" vertical={false} />
                  <XAxis dataKey="tool" tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "var(--bg-surface)",
                      borderColor: "var(--border-default)",
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="ALLOW" fill="#15803D" radius={[3, 3, 0, 0]} isAnimationActive={false} />
                  <Bar dataKey="BLOCK" fill="#C62828" radius={[3, 3, 0, 0]} isAnimationActive={false} />
                  <Bar dataKey="REQUIRE_APPROVAL" fill="#D97706" radius={[3, 3, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </Card>

        <Card>
          <SectionHeader
            title="Threat Categories"
            description="Triggered security analyzer findings"
          />
          <div className="h-56 p-4">
            {!charts?.threat_categories?.length ? (
              <p className="py-12 text-center text-xs text-muted">
                No threat categories triggered in this range.
              </p>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.threat_categories} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border-default)" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                  <YAxis
                    type="category"
                    dataKey="category"
                    width={120}
                    tick={{ fontSize: 10, fill: "var(--text-secondary)" }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "var(--bg-surface)",
                      borderColor: "var(--border-default)",
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="count" fill="#C62828" radius={[0, 4, 4, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </Card>

        <Card>
          <SectionHeader
            title="Risk Score Distribution"
            description="Assessed risk scores (0-100 scale)"
          />
          <div className="h-56 p-4">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts?.risk_score_distribution || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border-default)" vertical={false} />
                <XAxis dataKey="range" tick={{ fontSize: 10, fill: "var(--text-secondary)" }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "var(--bg-surface)",
                    borderColor: "var(--border-default)",
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="count" fill="#EF4444" radius={[4, 4, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      {/* Operational Drilldown Row */}
      <div className="mt-5 grid gap-5 lg:grid-cols-2">
        {/* Live Security Event Feed */}
        <Card>
          <SectionHeader
            title="Live Security Event Feed"
            description="Recent Content Monitoring and Runtime Action Protection alerts"
            actions={
              <Link href="/live-monitor" className="text-xs font-medium text-[#C62828] hover:underline dark:text-[#f87171]">
                Live Monitor →
              </Link>
            }
          />
          <div className="divide-y divide-border">
            {!data?.live_events?.length ? (
              <p className="p-6 text-center text-xs text-muted">No live security events recorded in range.</p>
            ) : (
              data.live_events.slice(0, 6).map((ev) => (
                <div key={ev.id} className="flex items-start justify-between gap-3 px-5 py-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-muted">
                        {ev.event_category}
                      </span>
                      <span className="truncate text-xs font-semibold text-foreground">
                        {ev.title}
                      </span>
                    </div>
                    <p className="mt-1 line-clamp-1 text-xs text-muted">{ev.summary}</p>
                  </div>
                  <DecisionBadge decision={ev.decision || ev.severity} />
                </div>
              ))
            )}
          </div>
        </Card>

        {/* Recent Agent Activity & Execution Traces */}
        <Card>
          <SectionHeader
            title="Recent Agent Activity"
            description="Latest intercepted tool calls across internal & external agents"
            actions={
              <Link href="/traces" className="text-xs font-medium text-[#C62828] hover:underline dark:text-[#f87171]">
                Execution Traces →
              </Link>
            }
          />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border bg-surface-subtle/60 text-[11px] font-medium text-muted">
                  <th className="px-4 py-2.5">Action</th>
                  <th className="px-3 py-2.5">Tool</th>
                  <th className="px-3 py-2.5">Origin</th>
                  <th className="px-3 py-2.5">Decision</th>
                  <th className="px-4 py-2.5 text-right">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {!data?.recent_traces?.length ? (
                  <tr>
                    <td colSpan={5} className="px-5 py-8 text-center text-xs text-muted">
                      No execution traces recorded yet.
                    </td>
                  </tr>
                ) : (
                  data.recent_traces.slice(0, 6).map((tr) => (
                    <tr key={tr.action_code} className="hover:bg-surface-hover">
                      <td className="whitespace-nowrap px-4 py-2.5 font-mono font-semibold text-[#C62828] dark:text-[#f87171]">
                        <Link href={`/traces?action=${tr.action_code}`} className="hover:underline">
                          {tr.action_code}
                        </Link>
                      </td>
                      <td className="max-w-[140px] truncate px-3 py-2.5 font-mono text-foreground">
                        {tr.tool}
                      </td>
                      <td className="max-w-[110px] truncate px-3 py-2.5 font-mono text-[11px] text-muted">
                        {tr.origin_source}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5">
                        <DecisionBadge decision={tr.decision} />
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right tabular-nums text-muted">
                        {Math.round(tr.latency_ms)} ms
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Card>
      </div>

      {/* Bottom Governance & Agent Health Grid */}
      <div className="mt-5 grid gap-5 lg:grid-cols-3">
        {/* Agent Health & Observable Risk Scores */}
        <Card className="lg:col-span-2">
          <SectionHeader
            title="Agent Health & Observable Risk Scores"
            description="Heartbeat, error rate, and transparent event-derived risk scores"
            actions={
              <Link href="/connected-agents" className="text-xs font-medium text-[#C62828] hover:underline dark:text-[#f87171]">
                All Agents →
              </Link>
            }
          />
          <div className="divide-y divide-border">
            {!data?.agent_health?.length ? (
              <EmptyState
                icon={<Cpu className="h-5 w-5" />}
                title="No external agents registered"
                description="Register an external LangGraph, Python SDK, or MCP agent in Integration Center."
              />
            ) : (
              data.agent_health.slice(0, 5).map((ag) => (
                <div
                  key={ag.id}
                  className="flex flex-wrap items-center justify-between gap-3 px-5 py-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <Link
                        href={`/connected-agents/${ag.id}`}
                        className="text-xs font-semibold text-foreground hover:text-[#C62828]"
                      >
                        {ag.name}
                      </Link>
                      <span className="font-mono text-[11px] text-muted">{ag.agent_code}</span>
                      <DecisionBadge decision={ag.connection_status} />
                    </div>
                    <p className="mt-0.5 text-[11px] text-muted">
                      {ag.total_requests} reqs · {ag.blocked_count} blocked · {ag.avg_latency_ms} ms avg
                    </p>
                  </div>

                  <div className="flex items-center gap-3">
                    <div className="text-right">
                      <p className="text-[10px] uppercase tracking-wide text-subtle">
                        Risk Score
                      </p>
                      <p className="tabular-nums text-sm font-bold text-foreground">
                        {ag.risk_score}/100
                      </p>
                    </div>
                    <DecisionBadge decision={ag.risk_tier} />
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>

        {/* Right Stack: Recent Incidents, Most Blocked Tools & Pending Approvals */}
        <div className="min-w-0 space-y-5">
          <Card>
            <SectionHeader
              title="Recent Security Incidents"
              description="Clustered high-risk alerts"
              actions={
                <Link href="/incidents" className="text-xs font-medium text-[#C62828] hover:underline dark:text-[#f87171]">
                  Incident Center →
                </Link>
              }
            />
            <div className="divide-y divide-border">
              {!recentIncidents.length ? (
                <p className="p-5 text-center text-xs text-muted">No open security incidents.</p>
              ) : (
                recentIncidents.map((inc) => (
                  <Link
                    key={inc.id}
                    href="/incidents"
                    className="block px-4 py-2.5 transition-colors hover:bg-surface-subtle"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-xs font-semibold text-[#C62828] dark:text-[#f87171]">
                        {inc.incident_code} · {inc.primary_tool}
                      </span>
                      <DecisionBadge decision={inc.severity} />
                    </div>
                    <p className="mt-0.5 line-clamp-1 text-[11px] text-muted">{inc.title}</p>
                  </Link>
                ))
              )}
            </div>
          </Card>

          <Card>
            <SectionHeader
              title="Most Blocked Operations"
              description="Top operations stopped by policy"
            />
            <div className="divide-y divide-border">
              {!data?.most_blocked_tools?.length ? (
                <p className="p-5 text-center text-xs text-muted">No blocked operations in window.</p>
              ) : (
                data.most_blocked_tools.map((item) => (
                  <div key={item.operation} className="flex items-center justify-between px-4 py-2.5 text-xs">
                    <span className="truncate font-mono text-foreground">{item.operation}</span>
                    <span className="rounded bg-[#C62828]/12 px-2 py-0.5 font-mono text-[11px] font-semibold text-[#C62828] dark:text-[#fca5a5]">
                      {item.blocked_count} blocked
                    </span>
                  </div>
                ))
              )}
            </div>
          </Card>

          <Card>
            <SectionHeader
              title="Pending Approvals"
              description="Awaiting human review"
              actions={
                <Link href="/approvals" className="text-xs font-medium text-[#C62828] hover:underline dark:text-[#f87171]">
                  Review →
                </Link>
              }
            />
            <div className="divide-y divide-border">
              {!data?.pending_approvals_preview?.length ? (
                <div className="flex items-center gap-2 px-4 py-4 text-xs text-muted">
                  <CheckCircle2 className="h-4 w-4 text-[#15803D]" />
                  <span>Approval queue is clear.</span>
                </div>
              ) : (
                data.pending_approvals_preview.map((item) => (
                  <Link
                    key={item.id}
                    href="/approvals"
                    className="block px-4 py-2.5 hover:bg-surface-subtle"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-semibold text-[#D97706]">
                        {item.action_code} · {item.operation}
                      </span>
                      <DecisionBadge decision="PENDING" />
                    </div>
                    <p className="mt-0.5 line-clamp-1 text-[11px] text-muted">{item.reason}</p>
                  </Link>
                ))
              )}
            </div>
          </Card>
        </div>
      </div>
    </AppShell>
  );
}
