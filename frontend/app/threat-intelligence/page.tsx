"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, GitMerge, Radar, RefreshCw, ShieldAlert } from "lucide-react";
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
import {
  GatewayActionTrace,
  SecurityIncidentItem,
  SecurityMonitorEvent,
  V3DashboardResponse,
} from "@/types";

type IntelTab = "indicators" | "correlation" | "patterns";

interface ThreatIndicatorRow {
  id: string;
  indicatorType: string;
  actionCode: string;
  agentLabel: string;
  operation: string;
  origin: string;
  severity: string;
  summary: string;
  createdAt: string;
}

export default function ThreatIntelligencePage() {
  const [tab, setTab] = useState<IntelTab>("indicators");
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");

  const dashQuery = useQuery<V3DashboardResponse>({
    queryKey: ["threat-intel-dash"],
    queryFn: () => apiFetch("/api/v3/dashboard?range=30d"),
  });

  const eventsQuery = useQuery<{ items: SecurityMonitorEvent[] }>({
    queryKey: ["threat-intel-events"],
    queryFn: () => apiFetch("/api/v2/monitor/events?limit=150"),
  });

  const actionsQuery = useQuery<{ items: GatewayActionTrace[] }>({
    queryKey: ["threat-intel-actions"],
    queryFn: () => apiFetch("/api/v2/gateway/actions?limit=150"),
  });

  const incidentsQuery = useQuery<{ items: SecurityIncidentItem[] }>({
    queryKey: ["threat-intel-incidents"],
    queryFn: () => apiFetch("/api/v3/incidents"),
  });

  const indicators = useMemo<ThreatIndicatorRow[]>(() => {
    const out: ThreatIndicatorRow[] = [];
    for (const ev of eventsQuery.data?.items || []) {
      if (
        ev.severity === "HIGH" ||
        ev.severity === "CRITICAL" ||
        ev.decision === "BLOCK" ||
        ev.event_category === "THREAT_ALERT" ||
        ev.event_category === "THREAT_SIGNAL"
      ) {
        out.push({
          id: `ev-${ev.id}`,
          indicatorType: ev.event_type,
          actionCode: ev.action_code || "SYSTEM",
          agentLabel: ev.agent_id ? ev.agent_id.slice(0, 8) : "Gateway",
          operation: ev.source_type,
          origin: ev.event_category,
          severity: ev.severity || "HIGH",
          summary: ev.summary || ev.title,
          createdAt: ev.created_at || "",
        });
      }
    }
    for (const act of actionsQuery.data?.items || []) {
      if (act.decision === "BLOCK" || act.risk_level === "HIGH" || act.risk_level === "CRITICAL") {
        out.push({
          id: `act-${act.id}`,
          indicatorType:
            act.origin_source_type !== "USER_INPUT" ? "UNTRUSTED_ORIGIN_TRIGGER" : "POLICY_VIOLATION",
          actionCode: act.action_code,
          agentLabel: `${act.agent_name} (${act.agent_code || "INTERNAL"})`,
          operation: `${act.tool_name}.${act.operation}`,
          origin: act.origin_source_type,
          severity: act.risk_level || "HIGH",
          summary: act.reason || "Blocked by deterministic policy engine",
          createdAt: act.created_at || "",
        });
      }
    }
    return out.sort((a, b) => (b.createdAt || "").localeCompare(a.createdAt || ""));
  }, [eventsQuery.data, actionsQuery.data]);

  const filteredIndicators = useMemo(() => {
    return indicators.filter((row) => {
      if (severityFilter && row.severity !== severityFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          row.indicatorType.toLowerCase().includes(q) ||
          row.actionCode.toLowerCase().includes(q) ||
          row.operation.toLowerCase().includes(q) ||
          row.summary.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [indicators, search, severityFilter]);

  // Multi-step attack correlation grouped by session_id across untrusted/blocked traces + incidents
  const correlatedChains = useMemo(() => {
    const bySession: Record<string, GatewayActionTrace[]> = {};
    for (const act of actionsQuery.data?.items || []) {
      if (!bySession[act.session_id]) bySession[act.session_id] = [];
      bySession[act.session_id].push(act);
    }
    return Object.entries(bySession)
      .map(([sessionId, steps]) => {
        const ordered = [...steps].sort((a, b) => (a.created_at || "").localeCompare(b.created_at || ""));
        const blockedSteps = ordered.filter((s) => s.decision === "BLOCK");
        const untrustedSteps = ordered.filter((s) => s.origin_source_type !== "USER_INPUT");
        return {
          sessionId,
          steps: ordered,
          blockedCount: blockedSteps.length,
          untrustedCount: untrustedSteps.length,
          agentName: ordered[0]?.agent_name || "Internal Agent",
          riskPeak: ordered.some((s) => s.risk_level === "CRITICAL")
            ? "CRITICAL"
            : ordered.some((s) => s.risk_level === "HIGH")
              ? "HIGH"
              : "MEDIUM",
        };
      })
      .filter((c) => c.blockedCount > 0 || (c.steps.length > 1 && c.untrustedCount > 0))
      .sort((a, b) => b.blockedCount - a.blockedCount || b.steps.length - a.steps.length);
  }, [actionsQuery.data]);

  const indicatorColumns: Array<DataColumn<ThreatIndicatorRow>> = [
    {
      key: "type",
      header: "Indicator Type",
      sortValue: (r) => r.indicatorType,
      render: (r) => <span className="font-mono text-[11px] font-semibold text-foreground">{r.indicatorType}</span>,
    },
    {
      key: "action",
      header: "Ref / Action",
      sortValue: (r) => r.actionCode,
      render: (r) =>
        r.actionCode.startsWith("ACT-") ? (
          <Link href={`/traces?action=${r.actionCode}`} className="font-mono text-[#C62828] hover:underline">
            {r.actionCode}
          </Link>
        ) : (
          <span className="font-mono text-muted">{r.actionCode}</span>
        ),
    },
    {
      key: "op",
      header: "Surface / Origin",
      sortValue: (r) => r.operation,
      render: (r) => (
        <div>
          <p className="font-mono text-[11px] text-foreground">{r.operation}</p>
          <p className="text-[10px] text-subtle">{r.origin}</p>
        </div>
      ),
    },
    {
      key: "severity",
      header: "Severity",
      sortValue: (r) => r.severity,
      render: (r) => <DecisionBadge decision={r.severity} />,
    },
    {
      key: "summary",
      header: "Observed Signal",
      render: (r) => <span className="line-clamp-2 max-w-md text-muted">{r.summary}</span>,
    },
    {
      key: "time",
      header: "Detected",
      sortValue: (r) => r.createdAt,
      render: (r) => (
        <span className="whitespace-nowrap text-muted">
          {r.createdAt ? new Date(r.createdAt).toLocaleString() : "—"}
        </span>
      ),
    },
  ];

  const threatCats = dashQuery.data?.charts?.threat_categories || [];
  const blockedOps = dashQuery.data?.most_blocked_tools || [];
  const incidents = incidentsQuery.data?.items || [];

  return (
    <AppShell
      title="Threat Intelligence"
      subtitle="Observed prompt-injection indicators, multi-step attack correlation chains, and blocked attack patterns"
      actions={
        <Button
          variant="secondary"
          size="sm"
          onClick={() => {
            dashQuery.refetch();
            eventsQuery.refetch();
            actionsQuery.refetch();
            incidentsQuery.refetch();
          }}
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh Intel
        </Button>
      }
    >
      <HonestCapabilityBanner
        title="Observable Telemetry Grounding"
        description="Threat indicators and multi-step correlation chains below are derived strictly from recorded Gateway assessments, provenance origins, and security events in your active tenant. External threat feeds (STIX/TAXII) are not connected."
      />

      {(dashQuery.isError || eventsQuery.isError) && (
        <div className="mb-5">
          <ErrorState
            message={((dashQuery.error || eventsQuery.error) as Error).message}
            onRetry={() => {
              dashQuery.refetch();
              eventsQuery.refetch();
            }}
          />
        </div>
      )}

      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Threat Indicators (30d)"
          value={indicators.length}
          tone="danger"
          icon={<Radar className="h-4 w-4" />}
          loading={eventsQuery.isLoading || actionsQuery.isLoading}
        />
        <MetricTile
          label="Correlated Attack Sessions"
          value={correlatedChains.length}
          tone="warning"
          icon={<GitMerge className="h-4 w-4" />}
          loading={actionsQuery.isLoading}
        />
        <MetricTile
          label="Clustered Incidents"
          value={incidents.length}
          tone="primary"
          icon={<ShieldAlert className="h-4 w-4" />}
          loading={incidentsQuery.isLoading}
        />
        <MetricTile
          label="Prompt Injection Signals"
          value={threatCats.find((c) => c.category === "Prompt Injection")?.count ?? 0}
          tone="danger"
          icon={<AlertTriangle className="h-4 w-4" />}
          loading={dashQuery.isLoading}
        />
      </div>

      <PageTabs
        active={tab}
        onChange={setTab}
        tabs={[
          { key: "indicators", label: "Threat Indicators", badge: filteredIndicators.length, icon: Radar },
          { key: "correlation", label: "Multi-Step Attack Correlation", badge: correlatedChains.length, icon: GitMerge },
          { key: "patterns", label: "Attack Patterns & Summaries", icon: ShieldAlert },
        ]}
      />

      {tab === "indicators" && (
        <>
          <FilterToolbar
            search={search}
            onSearchChange={setSearch}
            searchPlaceholder="Search indicator type, action code, operation, or summary..."
            hasActiveFilters={Boolean(severityFilter)}
            onClear={() => {
              setSearch("");
              setSeverityFilter("");
            }}
            filters={
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                aria-label="Filter by severity"
                className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
              >
                <option value="">All Severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            }
          />
          <DataTable
            rows={filteredIndicators}
            columns={indicatorColumns}
            rowKey={(r) => r.id}
            loading={eventsQuery.isLoading || actionsQuery.isLoading}
            emptyIcon={<Radar className="h-5 w-5" />}
            emptyTitle="No threat indicators triggered"
            emptyDescription="Run scenarios in Attack Lab or submit untrusted gateway tool calls to observe real indicators."
          />
        </>
      )}

      {tab === "correlation" && (
        <div className="space-y-4">
          {correlatedChains.length === 0 ? (
            <Card className="p-8 text-center text-xs text-muted">
              No multi-step or blocked session chains observed yet. Run Attack Lab or the External Agent Demo to observe correlated origin-to-block sequences.
            </Card>
          ) : (
            correlatedChains.map((chain) => (
              <Card key={chain.sessionId} className="overflow-hidden">
                <SectionHeader
                  title={`Session ${chain.sessionId.slice(0, 12)}… — ${chain.agentName}`}
                  description={`${chain.steps.length} step(s) · ${chain.untrustedCount} untrusted-origin action(s) · ${chain.blockedCount} blocked`}
                  actions={
                    <div className="flex items-center gap-2">
                      <DecisionBadge decision={chain.riskPeak} />
                      <Link
                        href={`/provenance?session=${chain.sessionId}`}
                        className="text-xs font-medium text-[#C62828] hover:underline"
                      >
                        Provenance Graph →
                      </Link>
                    </div>
                  }
                />
                <div className="divide-y divide-border px-5">
                  {chain.steps.map((st, idx) => (
                    <div key={st.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-surface-subtle font-mono text-[10px] font-semibold text-muted">
                          {idx + 1}
                        </span>
                        <Link
                          href={`/traces?action=${st.action_code}`}
                          className="font-mono font-semibold text-[#C62828] hover:underline"
                        >
                          {st.action_code}
                        </Link>
                        <span className="font-mono text-foreground">
                          {st.tool_name}.{st.operation}
                        </span>
                        <span className="rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-muted">
                          {st.origin_source_type}
                        </span>
                      </div>
                      <DecisionBadge decision={st.decision} />
                    </div>
                  ))}
                </div>
              </Card>
            ))
          )}
        </div>
      )}

      {tab === "patterns" && (
        <div className="grid gap-5 lg:grid-cols-2">
          <Card>
            <SectionHeader
              title="Threat Category Breakdown (30d)"
              description="Triggered deterministic and heuristic detector categories"
            />
            <div className="h-72 p-4">
              {!threatCats.length ? (
                <p className="py-16 text-center text-xs text-muted">No threat categories triggered yet.</p>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={threatCats} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border-default)" horizontal={false} />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                    <YAxis type="category" dataKey="category" width={150} tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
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
              title="Most Frequently Blocked Attack Surfaces"
              description="Operations stopped by policy, DLP, or injection rules"
            />
            <div className="divide-y divide-border">
              {!blockedOps.length ? (
                <p className="p-6 text-center text-xs text-muted">No blocked operations recorded.</p>
              ) : (
                blockedOps.map((op) => (
                  <div key={op.operation} className="flex items-center justify-between px-5 py-3 text-xs">
                    <div>
                      <p className="font-mono font-semibold text-foreground">{op.operation}</p>
                      <p className="text-[11px] text-muted">
                        {op.injection_count} prompt-injection trigger(s)
                      </p>
                    </div>
                    <DecisionBadge decision={`${op.blocked_count} BLOCKED`} />
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
      )}
    </AppShell>
  );
}
