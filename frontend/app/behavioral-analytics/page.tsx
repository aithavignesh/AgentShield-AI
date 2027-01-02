"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, Cpu, RefreshCw, TrendingUp } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { AppShell } from "@/components/AppShell";
import {
  DataColumn,
  DataTable,
  ErrorState,
  FilterToolbar,
  HonestCapabilityBanner,
  PageTabs,
} from "@/components/soc";
import { Button, Card, DecisionBadge, MetricTile, SectionHeader } from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { AgentHealthTelemetry, V3DashboardResponse } from "@/types";

type BehavioralTab = "baselines" | "leaderboard" | "trends";

export default function BehavioralAnalyticsPage() {
  const [tab, setTab] = useState<BehavioralTab>("baselines");
  const [range, setRange] = useState<"24h" | "7d" | "30d">("7d");
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

  const healthQuery = useQuery<{ total: number; items: AgentHealthTelemetry[] }>({
    queryKey: ["behavioral-agent-health"],
    queryFn: () => apiFetch("/api/v3/agents/health"),
    refetchInterval: 15000,
  });

  const dashQuery = useQuery<V3DashboardResponse>({
    queryKey: ["behavioral-dash", range],
    queryFn: () => apiFetch(`/api/v3/dashboard?range=${range}`),
  });

  const agents = useMemo(() => healthQuery.data?.items || [], [healthQuery.data]);

  const filteredAgents = useMemo(() => {
    return agents
      .filter((a) => {
        if (statusFilter && a.baseline.status !== statusFilter) return false;
        if (search.trim()) {
          const q = search.toLowerCase();
          return (
            a.name.toLowerCase().includes(q) ||
            a.agent_code.toLowerCase().includes(q) ||
            a.risk_reasons.join(" ").toLowerCase().includes(q)
          );
        }
        return true;
      })
      .sort((a, b) => b.risk_score - a.risk_score || b.blocked_count - a.blocked_count);
  }, [agents, search, statusFilter]);

  const elevatedCount = agents.filter((a) => a.baseline.status !== "NOMINAL").length;
  const avgRisk = agents.length
    ? Math.round(agents.reduce((s, a) => s + a.risk_score, 0) / agents.length)
    : 0;

  const columns: Array<DataColumn<AgentHealthTelemetry>> = [
    {
      key: "agent",
      header: "Agent",
      sortValue: (a) => a.name,
      render: (a) => (
        <div>
          <Link href={`/connected-agents/${a.id}`} className="font-semibold text-foreground hover:text-[#C62828]">
            {a.name}
          </Link>
          <p className="font-mono text-[11px] text-subtle">{a.agent_code}</p>
        </div>
      ),
    },
    {
      key: "baseline",
      header: "Baseline Status",
      sortValue: (a) => a.baseline.status,
      render: (a) => (
        <div>
          <DecisionBadge
            decision={a.baseline.status === "NOMINAL" ? "ACTIVE" : "WARNING"}
          />
          <p className="mt-0.5 font-mono text-[10px] text-muted">{a.baseline.status}</p>
        </div>
      ),
    },
    {
      key: "volume",
      header: "24h vs 7d Rolling Avg",
      sortValue: (a) => a.baseline.recent_24h_calls,
      render: (a) => (
        <span className="font-mono text-muted">
          <strong className="text-foreground">{a.baseline.recent_24h_calls}</strong> (24h) vs{" "}
          {a.baseline.rolling_daily_avg}/day
        </span>
      ),
    },
    {
      key: "risk",
      header: "Explainable Risk Score",
      sortValue: (a) => a.risk_score,
      render: (a) => (
        <div className="flex items-center gap-2">
          <span className="font-mono text-sm font-bold text-foreground">{a.risk_score}/100</span>
          <DecisionBadge decision={a.risk_tier} />
        </div>
      ),
    },
    {
      key: "drivers",
      header: "Explainable Risk Drivers",
      render: (a) => (
        <span className="line-clamp-2 max-w-sm text-muted">{a.risk_reasons.join(" · ")}</span>
      ),
    },
    {
      key: "ops",
      header: "Top Operations",
      render: (a) => (
        <span className="font-mono text-[11px] text-muted">
          {a.baseline.top_operations.map((o) => `${o.operation} (${o.count})`).join(", ") || "None"}
        </span>
      ),
    },
  ];

  return (
    <AppShell
      title="Behavioral Analytics"
      subtitle="Observable agent baselines, elevated-activity anomaly flags, explainable risk scoring, and activity comparisons"
      actions={
        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg border border-border bg-surface p-0.5">
            {(["24h", "7d", "30d"] as const).map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRange(r)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium ${
                  range === r ? "bg-[#C62828] text-white" : "text-muted hover:text-foreground"
                }`}
              >
                {r}
              </button>
            ))}
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              healthQuery.refetch();
              dashQuery.refetch();
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
        </div>
      }
    >
      <HonestCapabilityBanner
        title="Heuristic Observable Baselines"
        description="Anomaly flags compare 24-hour gateway call volume and block rates against rolling 7-day averages (HEURISTIC_OBSERVABLE_BASELINE). Explainable risk scores use min(100, block_rate*45 + high_risk_ratio*30 + min(30, injection_hits*10)). Unsupervised ML clustering is not enabled."
      />

      {healthQuery.isError && (
        <div className="mb-5">
          <ErrorState
            message={(healthQuery.error as Error).message}
            onRetry={() => healthQuery.refetch()}
          />
        </div>
      )}

      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Monitored Agents"
          value={agents.length}
          tone="primary"
          icon={<Cpu className="h-4 w-4" />}
          loading={healthQuery.isLoading}
        />
        <MetricTile
          label="Elevated Anomaly Flags"
          value={elevatedCount}
          sublabel="24h spike or >=40% block rate"
          tone="warning"
          icon={<AlertTriangle className="h-4 w-4" />}
          loading={healthQuery.isLoading}
        />
        <MetricTile
          label="Mean Fleet Risk Score"
          value={`${avgRisk}/100`}
          tone="neutral"
          icon={<Activity className="h-4 w-4" />}
          loading={healthQuery.isLoading}
        />
        <MetricTile
          label="Avg Gateway Latency"
          value={`${dashQuery.data?.kpis?.avg_latency_ms ?? 0} ms`}
          tone="success"
          icon={<TrendingUp className="h-4 w-4" />}
          loading={dashQuery.isLoading}
        />
      </div>

      <PageTabs
        active={tab}
        onChange={setTab}
        tabs={[
          { key: "baselines", label: "Baselines & Anomalies", badge: filteredAgents.length, icon: Activity },
          { key: "leaderboard", label: "Agent Risk Leaderboard & Comparisons", icon: Cpu },
          { key: "trends", label: "Risk Score & Volume Trends", icon: TrendingUp },
        ]}
      />

      {(tab === "baselines" || tab === "leaderboard") && (
        <>
          <FilterToolbar
            search={search}
            onSearchChange={setSearch}
            searchPlaceholder="Search agent name, code, or risk driver..."
            hasActiveFilters={Boolean(statusFilter)}
            onClear={() => {
              setSearch("");
              setStatusFilter("");
            }}
            filters={
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
              >
                <option value="">All Baseline States</option>
                <option value="NOMINAL">NOMINAL</option>
                <option value="ELEVATED_ACTIVITY_HEURISTIC">ELEVATED_ACTIVITY_HEURISTIC</option>
              </select>
            }
          />
          <DataTable
            rows={filteredAgents}
            columns={columns}
            rowKey={(a) => a.id}
            loading={healthQuery.isLoading}
            emptyIcon={<Activity className="h-5 w-5" />}
            emptyTitle="No agent behavioral data yet"
            emptyDescription="Register external agents and send tool calls through Gateway v2 to establish baselines."
          />
        </>
      )}

      {tab === "trends" && (
        <div className="grid gap-5 lg:grid-cols-2">
          <Card>
            <SectionHeader
              title="Agent Allowed vs Blocked Comparison"
              description="Per-agent runtime activity comparison"
            />
            <div className="h-72 p-4">
              {!dashQuery.data?.charts?.agent_activity?.length ? (
                <p className="py-16 text-center text-xs text-muted">No agent activity in window.</p>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={dashQuery.data.charts.agent_activity}>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border-default)" vertical={false} />
                    <XAxis dataKey="agent" tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "var(--bg-surface)",
                        borderColor: "var(--border-default)",
                        fontSize: 12,
                      }}
                    />
                    <Bar dataKey="allowed" fill="#15803D" radius={[3, 3, 0, 0]} isAnimationActive={false} />
                    <Bar dataKey="blocked" fill="#C62828" radius={[3, 3, 0, 0]} isAnimationActive={false} />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </Card>

          <Card>
            <SectionHeader
              title={`Risk Score Distribution (${range})`}
              description="0-100 risk buckets across intercepted assessments"
            />
            <div className="h-72 p-4">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={dashQuery.data?.charts?.risk_score_distribution || []}>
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
                  <Bar dataKey="count" fill="#C62828" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Card>
        </div>
      )}
    </AppShell>
  );
}
