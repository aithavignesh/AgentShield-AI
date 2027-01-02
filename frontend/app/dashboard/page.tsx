"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Ban,
  Bot,
  CheckCircle2,
  Clock,
  Cpu,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from "lucide-react";
import {
  Area,
  AreaChart,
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
import { ErrorState } from "@/components/soc";
import {
  Button,
  Card,
  DecisionBadge,
  EmptyState,
  MetricTile,
  SectionHeader,
  TableSkeleton,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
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
  const recentIncidents = (incidentsQuery.data?.items || []).slice(0, 5);

  const riskLeaderboard = useMemo(() => {
    const items = [...(data?.agent_health || [])];
    items.sort((a, b) => b.risk_score - a.risk_score || b.blocked_count - a.blocked_count);
    return items.slice(0, 6);
  }, [data?.agent_health]);

  return (
    <AppShell
      title="Overview"
      subtitle="High-level enterprise security posture, gateway enforcement health, and agent risk leaderboard"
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
          <Link href="/reports">
            <Button variant="secondary" size="sm">
              Analytics &amp; Reports
            </Button>
          </Link>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              dashQuery.refetch();
              incidentsQuery.refetch();
            }}
            disabled={dashQuery.isFetching}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${dashQuery.isFetching ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        </div>
      }
    >
      {dashQuery.isError && (
        <div className="mb-5">
          <ErrorState
            message={(dashQuery.error as Error).message}
            onRetry={() => dashQuery.refetch()}
          />
        </div>
      )}

      {/* Gateway Health & Quick SOC Navigation Strip */}
      <Card className="mb-5 px-5 py-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#15803D]/30 bg-[#15803D]/10 px-2.5 py-1 font-semibold text-[#15803D] dark:text-[#4ade80]">
              <span className="h-2 w-2 rounded-full bg-[#15803D] dark:bg-[#4ade80]" />
              Gateway {data?.gateway_health?.status || "ONLINE"}
            </span>
            <span className="text-muted">
              Policy:{" "}
              <strong className="text-foreground">
                {data?.gateway_health?.active_policy || "Default Runtime Policy"}
              </strong>{" "}
              (v{data?.gateway_health?.policy_version ?? 1})
            </span>
            <span className="hidden text-subtle sm:inline">|</span>
            <span className="text-muted">
              Mode:{" "}
              <strong className="text-foreground">
                {data?.gateway_health?.fail_closed !== false ? "Fail-Closed" : "Custom"}
              </strong>
            </span>
            <span className="hidden text-subtle sm:inline">|</span>
            <span className="text-muted">
              Availability:{" "}
              <strong className="text-foreground">{kpis?.gateway_availability_pct ?? 100}%</strong>
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Link
              href="/security-operations"
              className="rounded-md border border-border bg-surface-subtle px-2.5 py-1 font-medium text-foreground transition-colors hover:border-[#C62828]/40 hover:text-[#C62828]"
            >
              SecOps Stream
            </Link>
            <Link
              href="/threat-intelligence"
              className="rounded-md border border-border bg-surface-subtle px-2.5 py-1 font-medium text-foreground transition-colors hover:border-[#C62828]/40 hover:text-[#C62828]"
            >
              Threat Intel
            </Link>
            <Link
              href="/attack-lab"
              className="rounded-md border border-border bg-surface-subtle px-2.5 py-1 font-medium text-foreground transition-colors hover:border-[#C62828]/40 hover:text-[#C62828]"
            >
              Attack Lab
            </Link>
          </div>
        </div>
      </Card>

      {/* High-Level SOC KPI Strip */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <MetricTile
          label="Registered Agents"
          value={kpis?.registered_agents ?? 0}
          sublabel="Total agent identities"
          tone="primary"
          loading={loading}
          icon={<Cpu className="h-4 w-4" />}
        />
        <MetricTile
          label="Active Agents"
          value={kpis?.active_agents ?? 0}
          sublabel="Valid credentials"
          tone="success"
          loading={loading}
          icon={<Bot className="h-4 w-4" />}
        />
        <MetricTile
          label="Total Tool Executions"
          value={kpis?.total_executions ?? 0}
          sublabel={`${kpis?.avg_latency_ms ?? 0} ms avg`}
          tone="neutral"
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
          sublabel={`${kpis?.high_risk_events ?? 0} high/critical`}
          tone="danger"
          loading={loading}
          icon={<AlertTriangle className="h-4 w-4" />}
        />
      </div>

      {/* Primary Charts */}
      <div className="mt-5 grid gap-5 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <SectionHeader
            title="Gateway Activity Timeline"
            description={`Runtime decisions (${range}) across internal and external agents`}
          />
          <div className="h-72 p-4">
            {loading ? (
              <TableSkeleton rows={4} />
            ) : !charts?.events_over_time?.length ? (
              <EmptyState
                icon={<Activity className="h-5 w-5" />}
                title="No events in selected window"
                description="Run a simulation in Attack Lab or submit tool calls via SDK to populate activity trends."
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
                  <Area type="monotone" dataKey="ALLOW" stackId="1" stroke="#15803D" fill="#15803D" fillOpacity={0.22} isAnimationActive={false} />
                  <Area type="monotone" dataKey="BLOCK" stackId="1" stroke="#C62828" fill="#C62828" fillOpacity={0.24} isAnimationActive={false} />
                  <Area type="monotone" dataKey="REQUIRE_APPROVAL" stackId="1" stroke="#D97706" fill="#D97706" fillOpacity={0.22} isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </Card>

        <Card>
          <SectionHeader
            title="Enforcement Decisions"
            description="Deterministic gateway outcomes"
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
                        <Cell key={entry.name} fill={DECISION_COLORS[entry.name] || "#C62828"} />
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
                    {item.name === "REQUIRE_APPROVAL" ? "APPROVAL" : item.name}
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

      {/* Agent Risk Leaderboard + Threat & Approval Summary */}
      <div className="mt-5 grid gap-5 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <SectionHeader
            title="Agent Risk Leaderboard"
            description="Connected agents ranked by observable event-derived risk score"
            actions={
              <Link
                href="/behavioral-analytics"
                className="inline-flex items-center gap-1 text-xs font-medium text-[#C62828] hover:underline dark:text-[#f87171]"
              >
                Behavioral Analytics
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            }
          />
          <div className="divide-y divide-border">
            {loading ? (
              <TableSkeleton rows={4} />
            ) : !riskLeaderboard.length ? (
              <EmptyState
                icon={<Cpu className="h-5 w-5" />}
                title="No external agents registered"
                description="Register an external agent in Integrations to track behavioral risk scores."
              />
            ) : (
              riskLeaderboard.map((ag, idx) => (
                <div
                  key={ag.id}
                  className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 hover:bg-surface-hover"
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle font-mono text-[11px] font-semibold text-muted">
                      #{idx + 1}
                    </span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Link
                          href={`/connected-agents/${ag.id}`}
                          className="text-xs font-semibold text-foreground hover:text-[#C62828]"
                        >
                          {ag.name}
                        </Link>
                        <span className="font-mono text-[11px] text-muted">{ag.agent_code}</span>
                        <DecisionBadge decision={ag.connection_status} />
                      </div>
                      <p className="mt-0.5 truncate text-[11px] text-muted">
                        {ag.total_requests} reqs · {ag.blocked_count} blocked · {ag.baseline?.status || "NOMINAL"}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-3">
                    <div className="text-right">
                      <p className="text-[10px] uppercase tracking-wide text-subtle">Risk Score</p>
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

        <div className="min-w-0 space-y-5">
          <Card>
            <SectionHeader
              title="Threat Summaries"
              description="Recent clustered security incidents"
              actions={
                <Link href="/threat-intelligence" className="text-xs font-medium text-[#C62828] hover:underline dark:text-[#f87171]">
                  Threat Intel →
                </Link>
              }
            />
            <div className="divide-y divide-border">
              {!recentIncidents.length ? (
                <div className="flex items-center gap-2 px-4 py-4 text-xs text-muted">
                  <ShieldCheck className="h-4 w-4 text-[#15803D]" />
                  <span>No active security incidents clustered.</span>
                </div>
              ) : (
                recentIncidents.map((inc) => (
                  <Link
                    key={inc.id}
                    href="/security-operations"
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
              title="Pending Approvals"
              description="High-impact actions awaiting sign-off"
              actions={
                <Link href="/approvals" className="text-xs font-medium text-[#C62828] hover:underline dark:text-[#f87171]">
                  Review Queue →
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

          <Card>
            <SectionHeader
              title="Recent Activity Snapshot"
              description="Latest intercepted gateway calls"
              actions={
                <Link href="/audit" className="text-xs font-medium text-[#C62828] hover:underline dark:text-[#f87171]">
                  Activity &amp; Audit →
                </Link>
              }
            />
            <div className="divide-y divide-border">
              {!data?.recent_traces?.length ? (
                <div className="flex items-center gap-2 px-4 py-4 text-xs text-muted">
                  <ShieldAlert className="h-4 w-4 text-muted" />
                  <span>No intercepted actions in range.</span>
                </div>
              ) : (
                data.recent_traces.slice(0, 4).map((tr) => (
                  <Link
                    key={tr.action_code}
                    href={`/traces?action=${tr.action_code}`}
                    className="flex items-center justify-between gap-2 px-4 py-2.5 text-xs hover:bg-surface-subtle"
                  >
                    <div className="min-w-0">
                      <span className="font-mono font-semibold text-[#C62828] dark:text-[#f87171]">
                        {tr.action_code}
                      </span>{" "}
                      <span className="truncate font-mono text-foreground">{tr.tool}</span>
                    </div>
                    <DecisionBadge decision={tr.decision} />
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
