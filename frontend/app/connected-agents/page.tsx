"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowRight, Cpu, Gauge, Plug, ShieldAlert, Wrench } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  DataColumn,
  DataTable,
  ErrorState,
  FilterToolbar,
  PageTabs,
  hasUserPermission,
  readStoredUser,
} from "@/components/soc";
import {
  Button,
  DecisionBadge,
  MetricTile,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { AgentHealthTelemetry, ExternalAgent } from "@/types";

type AgentMgmtTab = "directory" | "risk" | "lifecycle";

export default function ConnectedAgentsPage() {
  const { toast } = useToast();
  const [tab, setTab] = useState<AgentMgmtTab>("directory");
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [riskFilter, setRiskFilter] = useState("");
  const currentUser = useMemo(() => readStoredUser(), []);
  const canSuspend = hasUserPermission(currentUser, "can_suspend_agents");

  const agentsQuery = useQuery<{ items: ExternalAgent[] }>({
    queryKey: ["connected-agents"],
    queryFn: () => apiFetch("/api/v2/gateway/agents"),
    refetchInterval: 10000,
  });

  const healthQuery = useQuery<{ items: AgentHealthTelemetry[] }>({
    queryKey: ["connected-agents-health"],
    queryFn: () => apiFetch("/api/v3/agents/health"),
    refetchInterval: 15000,
  });

  const controlMutation = useMutation({
    mutationFn: ({ id, action }: { id: string; action: "suspend" | "reactivate" }) =>
      apiFetch(`/api/v2/gateway/agent/${id}/${action}`, {
        method: "POST",
        body: action === "suspend" ? JSON.stringify({ reason: "Manual SOC quarantine" }) : undefined,
      }),
    onSuccess: (_d, vars) => {
      toast({
        title: vars.action === "suspend" ? "Agent Suspended" : "Agent Reactivated",
        description: `Execution control updated for agent ${vars.id.slice(0, 8)}.`,
        kind: vars.action === "suspend" ? "info" : "success",
      });
      agentsQuery.refetch();
      healthQuery.refetch();
    },
    onError: (err) =>
      toast({ title: "Control update failed", description: (err as Error).message, kind: "error" }),
  });

  const resetBudgetMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/api/v2/gateway/agent/${id}/reset-daily-budget`, { method: "POST" }),
    onSuccess: () => {
      toast({ title: "Daily budget reset", kind: "success" });
      agentsQuery.refetch();
    },
    onError: (err) =>
      toast({ title: "Reset failed", description: (err as Error).message, kind: "error" }),
  });

  const healthMap = useMemo(() => {
    const m: Record<string, AgentHealthTelemetry> = {};
    (healthQuery.data?.items || []).forEach((h) => {
      m[h.id] = h;
    });
    return m;
  }, [healthQuery.data]);

  const agents = agentsQuery.data?.items || [];
  const filtered = useMemo(() => {
    return agents.filter((a) => {
      if (statusFilter && a.status !== statusFilter) return false;
      const h = healthMap[a.id];
      if (riskFilter && (h?.risk_tier || "LOW") !== riskFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          a.name.toLowerCase().includes(q) ||
          a.agent_code.toLowerCase().includes(q) ||
          a.registered_tools.join(" ").toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [agents, search, statusFilter, riskFilter, healthMap]);

  const activeCount = agents.filter((a) => a.status === "ACTIVE").length;
  const revokedCount = agents.filter((a) => a.status === "REVOKED").length;
  const elevatedRiskCount = agents.filter((a) => {
    const t = healthMap[a.id]?.risk_tier;
    return t === "HIGH" || t === "CRITICAL";
  }).length;

  const directoryColumns: Array<DataColumn<ExternalAgent>> = [
    {
      key: "agent",
      header: "Agent Identity",
      sortValue: (a) => a.name,
      render: (agent) => (
        <div>
          <p className="font-medium text-foreground">{agent.name}</p>
          <p className="font-mono text-[11px] text-subtle">
            {agent.agent_code} · v{agent.key_version ?? 1}
          </p>
        </div>
      ),
    },
    {
      key: "credential",
      header: "Credential",
      sortValue: (a) => a.api_key_prefix,
      render: (agent) => (
        <div>
          <p className="font-mono text-[11px] text-muted">{agent.api_key_prefix}…</p>
          <p className="text-[10px] text-subtle">
            Failures: {agent.failed_auth_count ?? 0}
          </p>
        </div>
      ),
    },
    {
      key: "tools",
      header: "Registered Tools",
      render: (agent) => (
        <span className="font-mono text-[11px] text-muted">
          {agent.registered_tools.join(", ") || "—"}
        </span>
      ),
    },
    {
      key: "risk",
      header: "Risk Score",
      sortValue: (a) => healthMap[a.id]?.risk_score ?? 0,
      render: (agent) => {
        const h = healthMap[agent.id];
        return h ? (
          <div className="flex items-center gap-1.5">
            <span className="font-mono font-semibold text-foreground">{h.risk_score}/100</span>
            <DecisionBadge decision={h.risk_tier} />
          </div>
        ) : (
          <span className="text-subtle">—</span>
        );
      },
    },
    {
      key: "state",
      header: "State",
      sortValue: (a) => a.execution_state || a.status,
      render: (agent) => <DecisionBadge decision={agent.execution_state || agent.status} />,
    },
    {
      key: "activity",
      header: "Last Activity",
      sortValue: (a) => a.last_activity_at || "",
      render: (agent) => (
        <span className="text-muted">
          {agent.last_activity_at ? new Date(agent.last_activity_at).toLocaleString() : "Never"}
        </span>
      ),
    },
    {
      key: "actions",
      header: "Control & Inspect",
      align: "right",
      render: (agent) => (
        <div className="inline-flex items-center gap-2">
          {canSuspend &&
            (agent.status === "ACTIVE" && (agent.execution_state || "ACTIVE") === "ACTIVE" ? (
              <Button
                size="sm"
                variant="danger"
                loading={controlMutation.isPending}
                onClick={() => controlMutation.mutate({ id: agent.id, action: "suspend" })}
              >
                Suspend
              </Button>
            ) : (
              agent.status === "ACTIVE" && (
                <Button
                  size="sm"
                  variant="secondary"
                  loading={controlMutation.isPending}
                  onClick={() => controlMutation.mutate({ id: agent.id, action: "reactivate" })}
                >
                  Reactivate
                </Button>
              )
            ))}
          <Link
            href={`/connected-agents/${agent.id}`}
            className="inline-flex items-center gap-1 font-medium text-[#C62828] hover:underline dark:text-[#f87171]"
          >
            Inspect
            <ArrowRight className="h-3 w-3" />
          </Link>
        </div>
      ),
    },
  ];

  const riskColumns: Array<DataColumn<ExternalAgent>> = [
    {
      key: "agent",
      header: "Agent",
      sortValue: (a) => a.name,
      render: (agent) => (
        <Link href={`/connected-agents/${agent.id}`} className="font-semibold text-foreground hover:text-[#C62828]">
          {agent.name} <span className="font-mono text-[11px] text-muted">({agent.agent_code})</span>
        </Link>
      ),
    },
    {
      key: "score",
      header: "Risk Score",
      sortValue: (a) => healthMap[a.id]?.risk_score ?? 0,
      render: (agent) => {
        const h = healthMap[agent.id];
        return (
          <div className="flex items-center gap-2">
            <span className="font-mono text-sm font-bold text-foreground">{h?.risk_score ?? 0}/100</span>
            <DecisionBadge decision={h?.risk_tier || "LOW"} />
          </div>
        );
      },
    },
    {
      key: "reasons",
      header: "Explainable Risk Drivers",
      render: (agent) => {
        const reasons = healthMap[agent.id]?.risk_reasons || ["No anomalies recorded"];
        return <span className="text-muted">{reasons.join(" · ")}</span>;
      },
    },
    {
      key: "requests",
      header: "Requests / Blocked",
      align: "right",
      sortValue: (a) => healthMap[a.id]?.total_requests ?? 0,
      render: (agent) => {
        const h = healthMap[agent.id];
        return (
          <span className="font-mono text-muted">
            {h?.total_requests ?? 0} / <span className="text-[#C62828]">{h?.blocked_count ?? 0}</span>
          </span>
        );
      },
    },
  ];

  const lifecycleColumns: Array<DataColumn<ExternalAgent>> = [
    {
      key: "agent",
      header: "Agent",
      sortValue: (a) => a.name,
      render: (agent) => (
        <Link href={`/connected-agents/${agent.id}`} className="font-semibold text-foreground hover:text-[#C62828]">
          {agent.name}
        </Link>
      ),
    },
    {
      key: "tier",
      header: "Trust Tier & Delegation",
      sortValue: (a) => a.trust_tier || "STANDARD",
      render: (agent) => (
        <span className="font-mono text-[11px] text-muted">
          {agent.trust_tier || "STANDARD"} · {agent.can_delegate ? "Can Delegate" : "No Delegation"}
        </span>
      ),
    },
    {
      key: "budget",
      header: "Daily Budget & Rate",
      sortValue: (a) => a.calls_today ?? 0,
      render: (agent) => (
        <span className="font-mono text-[11px] text-muted">
          {agent.calls_today ?? 0}/{agent.daily_tool_call_budget ?? 500} calls · ${agent.spent_usd_today ?? 0}/$
          {agent.max_spending_usd ?? 1000} · {agent.rate_limit_per_minute ?? 60}/min
        </span>
      ),
    },
    {
      key: "blocks",
      header: "Consecutive Blocks",
      sortValue: (a) => a.consecutive_blocks ?? 0,
      render: (agent) => (
        <span className="font-mono text-muted">
          {agent.consecutive_blocks ?? 0} / {agent.max_consecutive_blocks ?? 5}
        </span>
      ),
    },
    {
      key: "actions",
      header: "Quota Action",
      align: "right",
      render: (agent) => (
        <div className="inline-flex items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            loading={resetBudgetMutation.isPending}
            onClick={() => resetBudgetMutation.mutate(agent.id)}
          >
            Reset Daily Budget
          </Button>
          <Link href={`/connected-agents/${agent.id}`} className="text-xs font-medium text-[#C62828] hover:underline">
            Details
          </Link>
        </div>
      ),
    },
  ];

  return (
    <AppShell
      title="Agent Management"
      subtitle="Enterprise AI agent directory, dynamic explainable risk profiles, credential hygiene, and tool quotas"
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <Link href="/tool-inventory">
            <Button variant="secondary" size="sm">
              <Wrench className="h-3.5 w-3.5" />
              Tool Inventory
            </Button>
          </Link>
          <Link href="/integrations">
            <Button size="sm">
              <Plug className="h-3.5 w-3.5" />
              Register Agent
            </Button>
          </Link>
        </div>
      }
    >
      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Total Registered Agents"
          value={agents.length}
          icon={<Cpu className="h-4 w-4" />}
          tone="primary"
          loading={agentsQuery.isLoading}
        />
        <MetricTile
          label="Active Agents"
          value={activeCount}
          tone="success"
          loading={agentsQuery.isLoading}
        />
        <MetricTile
          label="High / Critical Risk"
          value={elevatedRiskCount}
          tone="warning"
          loading={healthQuery.isLoading}
        />
        <MetricTile
          label="Revoked Agents"
          value={revokedCount}
          tone="danger"
          loading={agentsQuery.isLoading}
        />
      </div>

      {agentsQuery.isError && (
        <div className="mb-5">
          <ErrorState
            message={(agentsQuery.error as Error).message}
            onRetry={() => agentsQuery.refetch()}
          />
        </div>
      )}

      <PageTabs
        active={tab}
        onChange={setTab}
        tabs={[
          { key: "directory", label: "Agent Directory", badge: filtered.length, icon: Cpu },
          { key: "risk", label: "Dynamic Risk Profiles", icon: ShieldAlert },
          { key: "lifecycle", label: "Quotas & Lifecycle", icon: Gauge },
        ]}
      />

      <FilterToolbar
        search={search}
        onSearchChange={setSearch}
        searchPlaceholder="Search by agent name, code, or tool..."
        hasActiveFilters={Boolean(statusFilter || riskFilter)}
        onClear={() => {
          setSearch("");
          setStatusFilter("");
          setRiskFilter("");
        }}
        filters={
          <>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter by status"
              className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
            >
              <option value="">All Statuses</option>
              <option value="ACTIVE">ACTIVE</option>
              <option value="REVOKED">REVOKED</option>
            </select>
            <select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
              aria-label="Filter by risk tier"
              className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
            >
              <option value="">All Risk Tiers</option>
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
          </>
        }
      />

      {tab === "directory" && (
        <DataTable
          rows={filtered}
          columns={directoryColumns}
          rowKey={(r) => r.id}
          loading={agentsQuery.isLoading}
          emptyIcon={<Cpu className="h-5 w-5" />}
          emptyTitle="No matching agents"
          emptyDescription="Register a new agent via Integrations or adjust filters."
        />
      )}
      {tab === "risk" && (
        <DataTable
          rows={filtered}
          columns={riskColumns}
          rowKey={(r) => r.id}
          loading={agentsQuery.isLoading || healthQuery.isLoading}
          emptyIcon={<ShieldAlert className="h-5 w-5" />}
          emptyTitle="No agent risk profiles available"
        />
      )}
      {tab === "lifecycle" && (
        <DataTable
          rows={filtered}
          columns={lifecycleColumns}
          rowKey={(r) => r.id}
          loading={agentsQuery.isLoading}
          emptyIcon={<Gauge className="h-5 w-5" />}
          emptyTitle="No agent quotas found"
        />
      )}
    </AppShell>
  );
}
