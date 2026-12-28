"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  BarChart3,
  Download,
  FileText,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Area,
  AreaChart,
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
  Button,
  Card,
  DecisionBadge,
  MetricTile,
  SectionHeader,
} from "@/components/ui/primitives";
import {
  DataColumn,
  DataTable,
  ErrorState,
  HonestCapabilityBanner,
} from "@/components/soc";
import { apiFetch, downloadAuditCsv, downloadSecurityReport } from "@/services/api";
import { AgentHealthTelemetry, V3DashboardResponse } from "@/types";

export default function ReportsPage() {
  const [range, setRange] = useState<"1h" | "24h" | "7d" | "30d">("7d");

  const dashQuery = useQuery<V3DashboardResponse>({
    queryKey: ["reports-dashboard", range],
    queryFn: () => apiFetch(`/api/v3/dashboard?range=${range}`),
  });

  const agentHealthQuery = useQuery<{ items: AgentHealthTelemetry[] }>({
    queryKey: ["reports-agent-health"],
    queryFn: () => apiFetch("/api/v3/agents/health"),
  });

  const kpis = dashQuery.data?.kpis;
  const totalExec = kpis?.total_executions ?? 0;
  const blocked = kpis?.blocked_actions ?? 0;
  const blockRate = totalExec > 0 ? `${Math.round((blocked / totalExec) * 100)}%` : "0%";
  const timeline = dashQuery.data?.charts?.events_over_time || [];
  const categories = dashQuery.data?.charts?.threat_categories || [];

  const agentColumns: Array<DataColumn<AgentHealthTelemetry>> = [
    {
      key: "name",
      header: "Agent",
      sortValue: (a) => a.name,
      render: (a) => (
        <div>
          <Link
            href={`/connected-agents/${a.id}`}
            className="font-medium text-foreground hover:text-[#C62828]"
          >
            {a.name}
          </Link>
          <p className="font-mono text-[11px] text-subtle">{a.agent_code}</p>
        </div>
      ),
    },
    {
      key: "status",
      header: "Status",
      sortValue: (a) => a.status,
      render: (a) => <DecisionBadge decision={a.status} />,
    },
    {
      key: "calls",
      header: "Evaluated Calls",
      align: "right",
      sortValue: (a) => a.allowed_count + a.blocked_count,
      render: (a) => (
        <span className="font-mono text-xs text-foreground">
          {a.allowed_count + a.blocked_count}
        </span>
      ),
    },
    {
      key: "blocked",
      header: "Blocked",
      align: "right",
      sortValue: (a) => a.blocked_count,
      render: (a) => (
        <span className="font-mono text-xs text-[#C62828] dark:text-[#fca5a5]">
          {a.blocked_count}
        </span>
      ),
    },
    {
      key: "risk",
      header: "Dynamic Risk",
      align: "right",
      sortValue: (a) => a.risk_score ?? 0,
      render: (a) => (
        <div className="flex items-center justify-end gap-1.5">
          <span className="font-mono text-xs font-semibold text-foreground">
            {a.risk_score}/100
          </span>
          <DecisionBadge decision={a.risk_tier || "LOW"} />
        </div>
      ),
    },
    {
      key: "last",
      header: "Last Seen",
      sortValue: (a) => a.last_heartbeat_at || a.last_successful_request_at || "",
      render: (a) => {
        const ts = a.last_heartbeat_at || a.last_successful_request_at;
        return (
          <span className="font-mono text-[11px] text-muted">
            {ts ? new Date(ts).toLocaleString() : "Never"}
          </span>
        );
      },
    },
  ];

  return (
    <AppShell
      title="Reports & Analytics"
      subtitle="Executive security posture metrics, enforcement trends, agent scorecards, and exportable compliance reports"
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-border bg-surface p-0.5 text-xs">
            {(["1h", "24h", "7d", "30d"] as const).map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRange(r)}
                className={`rounded-md px-2.5 py-1 font-mono text-[11px] font-medium transition-colors ${
                  range === r
                    ? "bg-[#C62828] text-white"
                    : "text-muted hover:text-foreground"
                }`}
              >
                {r}
              </button>
            ))}
          </div>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => downloadSecurityReport(range, "csv")}
          >
            <Download className="h-3.5 w-3.5" />
            Security CSV
          </Button>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => downloadSecurityReport(range, "html")}
          >
            <FileText className="h-3.5 w-3.5" />
            Security HTML
          </Button>
          <Button size="sm" onClick={() => downloadAuditCsv(new URLSearchParams())}>
            <Download className="h-3.5 w-3.5" />
            Audit Chain CSV
          </Button>
        </div>
      }
    >
      {dashQuery.isError && (
        <div className="mb-5">
          <ErrorState
            message={(dashQuery.error as Error)?.message || "Failed to load reporting metrics."}
            onRetry={() => dashQuery.refetch()}
          />
        </div>
      )}

      <HonestCapabilityBanner
        title="Telemetry & Export Scope"
        description="All charts, block rates, and CSV/HTML reports are computed directly from tenant-isolated SecurityAssessment, ToolCall, ThreatAlert, and AuditLog tables in SQL."
      />

      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label={`Tool Executions (${range})`}
          value={totalExec}
          sublabel={`${kpis?.allowed_actions ?? 0} allowed`}
          icon={<Activity className="h-4 w-4" />}
          tone="primary"
        />
        <MetricTile
          label="Blocked Actions & Rate"
          value={blocked}
          sublabel={`${blockRate} block rate`}
          icon={<ShieldAlert className="h-4 w-4" />}
          tone="danger"
        />
        <MetricTile
          label="Pending Approvals"
          value={kpis?.pending_approvals ?? 0}
          sublabel={`${kpis?.high_risk_events ?? 0} high-risk events`}
          icon={<BarChart3 className="h-4 w-4" />}
          tone="warning"
        />
        <MetricTile
          label="Active Agents"
          value={`${kpis?.active_agents ?? 0} / ${kpis?.registered_agents ?? 0}`}
          sublabel={`Gateway availability ${kpis?.gateway_availability_pct ?? 100}%`}
          icon={<ShieldCheck className="h-4 w-4" />}
          tone="success"
        />
      </div>

      <div className="mb-5 grid gap-5 lg:grid-cols-2">
        <Card>
          <SectionHeader
            title={`Enforcement Activity Over Time (${range})`}
            description="Allowed, blocked, and approval-required tool actions across time buckets"
          />
          <div className="h-64 p-4">
            {timeline.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timeline}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis dataKey="bucket" tick={{ fontSize: 10 }} />
                  <YAxis tick={{ fontSize: 10 }} allowDecimals={false} />
                  <Tooltip />
                  <Area
                    type="monotone"
                    dataKey="ALLOW"
                    stackId="1"
                    stroke="#15803D"
                    fill="#15803D"
                    fillOpacity={0.25}
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="REQUIRE_APPROVAL"
                    stackId="1"
                    stroke="#D97706"
                    fill="#D97706"
                    fillOpacity={0.3}
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="BLOCK"
                    stackId="1"
                    stroke="#C62828"
                    fill="#C62828"
                    fillOpacity={0.35}
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <p className="pt-20 text-center text-xs text-muted">
                No telemetry recorded in the selected {range} window.
              </p>
            )}
          </div>
        </Card>

        <Card>
          <SectionHeader
            title="Threat Categories Breakdown"
            description="Distribution of injection, DLP, exfiltration, and policy violations"
          />
          <div className="h-64 p-4">
            {categories.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categories}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis dataKey="category" tick={{ fontSize: 10 }} />
                  <YAxis tick={{ fontSize: 10 }} allowDecimals={false} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#C62828" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <p className="pt-20 text-center text-xs text-muted">
                No threat categories triggered in this {range} window.
              </p>
            )}
          </div>
        </Card>
      </div>

      <div className="space-y-3">
        <SectionHeader
          title="Agent Security Scorecard"
          description="Per-agent execution volume, block frequency, and dynamic risk score"
        />
        <DataTable
          rows={agentHealthQuery.data?.items || []}
          columns={agentColumns}
          rowKey={(r) => r.id}
          loading={agentHealthQuery.isLoading}
          pageSize={10}
          emptyTitle="No external agents registered"
          emptyDescription="Register an external agent to generate behavioral and security compliance scorecards."
        />
      </div>
    </AppShell>
  );
}
