"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Cpu, Plug, Search } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  EmptyState,
  MetricTile,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { AgentHealthTelemetry, ExternalAgent } from "@/types";

export default function ConnectedAgentsPage() {
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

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
  }, [agents, search, statusFilter]);

  const activeCount = agents.filter((a) => a.status === "ACTIVE").length;
  const revokedCount = agents.filter((a) => a.status === "REVOKED").length;

  return (
    <AppShell
      title="Connected Agents"
      subtitle="Inspect registered external agent identities, tool permissions, credential status, and execution history"
      actions={
        <Link href="/integrations">
          <Button size="sm">
            <Plug className="h-3.5 w-3.5" />
            Register Agent
          </Button>
        </Link>
      }
    >
      <div className="mb-5 grid gap-3 sm:grid-cols-3">
        <MetricTile
          label="Total Registered Agents"
          value={agents.length}
          icon={<Cpu className="h-4 w-4" />}
          tone="primary"
        />
        <MetricTile
          label="Active Agents"
          value={activeCount}
          tone="success"
        />
        <MetricTile
          label="Revoked Agents"
          value={revokedCount}
          tone="danger"
        />
      </div>

      <Card className="mb-5 p-3.5">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-subtle" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search by agent name, code, or tool..."
              className="h-9 w-full rounded-md border border-border bg-surface-subtle pl-8 pr-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
            />
          </div>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
          >
            <option value="">All Statuses</option>
            <option value="ACTIVE">ACTIVE</option>
            <option value="REVOKED">REVOKED</option>
          </select>
        </div>
      </Card>

      <Card className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-surface-subtle text-[11px] text-muted">
              <tr>
                <th className="px-5 py-2.5 font-medium">Agent</th>
                <th className="px-5 py-2.5 font-medium">Framework</th>
                <th className="px-5 py-2.5 font-medium">Credential</th>
                <th className="px-5 py-2.5 font-medium">Registered Tools</th>
                <th className="px-5 py-2.5 font-medium">Risk Score</th>
                <th className="px-5 py-2.5 font-medium">Status</th>
                <th className="px-5 py-2.5 font-medium">Last Activity</th>
                <th className="px-5 py-2.5 font-medium text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {filtered.length ? (
                filtered.map((agent) => {
                  const fw = String(
                    agent.policy_config?.framework ||
                      agent.policy_config?.integration_framework ||
                      "gateway_v2"
                  );
                  const h = healthMap[agent.id];
                  return (
                    <tr key={agent.id} className="h-11 hover:bg-surface-hover">
                      <td className="px-5 py-2">
                        <p className="font-medium text-foreground">{agent.name}</p>
                        <p className="font-mono text-[11px] text-subtle">
                          {agent.agent_code}
                        </p>
                      </td>
                      <td className="px-5 py-2 font-mono text-[11px] text-muted">
                        {fw}
                      </td>
                      <td className="px-5 py-2 font-mono text-[11px] text-muted">
                        {agent.api_key_prefix}…
                      </td>
                      <td className="px-5 py-2 font-mono text-[11px] text-muted">
                        {agent.registered_tools.join(", ")}
                      </td>
                      <td className="px-5 py-2 font-mono text-[11px]">
                        {h ? (
                          <span className="font-semibold text-foreground">
                            {h.risk_score}/100 ({h.risk_tier})
                          </span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="px-5 py-2">
                        <DecisionBadge decision={agent.status} />
                      </td>
                      <td className="px-5 py-2 text-muted">
                        {agent.last_activity_at
                          ? new Date(agent.last_activity_at).toLocaleString()
                          : "Never"}
                      </td>
                      <td className="px-5 py-2 text-right">
                        <Link
                          href={`/connected-agents/${agent.id}`}
                          className="inline-flex items-center gap-1 font-medium text-[#C62828] hover:underline dark:text-[#f87171]"
                        >
                          Inspect
                          <ArrowRight className="h-3 w-3" />
                        </Link>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={7}>
                    <EmptyState
                      icon={<Cpu className="h-5 w-5" />}
                      title="No connected agents match"
                      description="Register an external agent in Agent Integrations to obtain an API key and start routing tool calls."
                      action={
                        <Link href="/integrations">
                          <Button size="sm">Open Integration Center</Button>
                        </Link>
                      }
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </AppShell>
  );
}
