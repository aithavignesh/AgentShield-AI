"use client";

import React, { use, useState } from "react";
import Link from "next/link";
import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowLeft, KeyRound, RefreshCw, ShieldOff } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  ConfirmDialog,
  CopyButton,
  DecisionBadge,
  EmptyState,
  MetricTile,
  SectionHeader,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { AgentHealthTelemetry, ExternalAgent, GatewayActionTrace } from "@/types";

export default function ConnectedAgentDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const [confirmMode, setConfirmMode] = useState<"rotate" | "revoke" | null>(null);
  const [newKey, setNewKey] = useState<string | null>(null);
  const { toast } = useToast();

  const agentQuery = useQuery<ExternalAgent>({
    queryKey: ["agent-detail", id],
    queryFn: () => apiFetch(`/api/v2/gateway/agent/${id}`),
  });

  const actionsQuery = useQuery<{ items: GatewayActionTrace[] }>({
    queryKey: ["agent-actions", id],
    queryFn: () => apiFetch(`/api/v2/gateway/actions?agent_id=${id}&limit=50`),
    refetchInterval: 8000,
  });

  const healthAllQuery = useQuery<{ items: AgentHealthTelemetry[] }>({
    queryKey: ["agent-detail-health"],
    queryFn: () => apiFetch("/api/v3/agents/health"),
    refetchInterval: 15000,
  });
  const telemetry = healthAllQuery.data?.items?.find(
    (h) => h.id === id || h.agent_code === agentQuery.data?.agent_code
  );

  const rotateMutation = useMutation({
    mutationFn: () =>
      apiFetch<ExternalAgent>(`/api/v2/gateway/agent/${id}/rotate-key`, {
        method: "POST",
      }),
    onSuccess: (res) => {
      if (res.api_key) setNewKey(res.api_key);
      setConfirmMode(null);
      agentQuery.refetch();
      toast({
        title: "API credential rotated",
        description: "Previous API key invalidated immediately.",
        kind: "success",
      });
    },
    onError: (err: Error) =>
      toast({ title: "Key rotation failed", description: err.message, kind: "error" }),
  });

  const revokeMutation = useMutation({
    mutationFn: () =>
      apiFetch<ExternalAgent>(`/api/v2/gateway/agent/${id}/revoke`, {
        method: "POST",
      }),
    onSuccess: () => {
      setConfirmMode(null);
      agentQuery.refetch();
      toast({
        title: "Agent credential revoked",
        description: "Gateway calls from this agent are now rejected.",
        kind: "info",
      });
    },
    onError: (err: Error) =>
      toast({ title: "Revocation failed", description: err.message, kind: "error" }),
  });

  const agent = agentQuery.data;
  const actions = actionsQuery.data?.items || [];
  const blocked = actions.filter((a) => a.decision === "BLOCK").length;
  const avgLat = actions.length
    ? (actions.reduce((acc, a) => acc + (a.latency_ms || 0), 0) / actions.length).toFixed(1)
    : "0";

  return (
    <AppShell
      title={agent ? `${agent.name} (${agent.agent_code})` : "Agent Detail"}
      subtitle={agent?.description || "Connected agent telemetry, permissions, and execution history"}
      actions={
        <div className="flex items-center gap-2">
          <Link href="/connected-agents">
            <Button variant="secondary" size="sm">
              <ArrowLeft className="h-3.5 w-3.5" />
              All Agents
            </Button>
          </Link>
          {agent && (
            <>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setConfirmMode("rotate")}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Rotate Key
              </Button>
              {agent.status === "ACTIVE" && (
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => setConfirmMode("revoke")}
                >
                  <ShieldOff className="h-3.5 w-3.5" />
                  Revoke
                </Button>
              )}
            </>
          )}
        </div>
      }
    >
      {newKey && (
        <Card className="mb-5 border-[#16A34A]/40 bg-[#16A34A]/10 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-xs font-semibold text-[#16A34A] dark:text-[#4ade80]">
              <KeyRound className="h-4 w-4" />
              New API Credential (Shown Once)
            </span>
            <CopyButton text={newKey} />
          </div>
          <code className="mt-2 block break-all rounded border border-border bg-canvas px-3 py-2 font-mono text-xs text-foreground">
            {newKey}
          </code>
        </Card>
      )}

      {agentQuery.isLoading && (
        <Card className="p-8 text-center text-xs text-muted">
          Loading agent profile and execution telemetry...
        </Card>
      )}

      {agentQuery.isError && (
        <Card className="border-[#DC4545]/30 bg-[#DC4545]/10 p-5 text-xs text-[#DC4545]">
          Failed to load agent details: {(agentQuery.error as Error).message}
        </Card>
      )}

      {agent && (
        <>
          <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <MetricTile
              label="Agent Status"
              value={agent.status}
              sublabel={`Prefix: ${agent.api_key_prefix}…`}
              tone={agent.status === "ACTIVE" ? "success" : "danger"}
            />
            <MetricTile
              label="Total Intercepted Calls"
              value={actions.length}
              sublabel="Via Gateway v2"
              tone="primary"
            />
            <MetricTile
              label="Blocked Calls"
              value={blocked}
              sublabel="Policy or injection blocks"
              tone="danger"
            />
            <MetricTile
              label="Avg Latency"
              value={`${avgLat} ms`}
              sublabel="Per intercepted action"
              tone="neutral"
            />
          </div>

          {telemetry && (
            <Card className="mb-5 p-5">
              <div className="grid gap-4 text-xs md:grid-cols-3">
                <div>
                  <p className="font-semibold text-foreground">
                    Observable Risk Score: {telemetry.risk_score}/100 ({telemetry.risk_tier})
                  </p>
                  <p className="mt-1 font-mono text-[10px] text-muted">
                    {telemetry.risk_formula}
                  </p>
                  <ul className="mt-2 space-y-1 text-muted">
                    {telemetry.risk_reasons.map((r) => (
                      <li key={r}>• {r}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <p className="font-semibold text-foreground">Agent Health &amp; Heartbeat</p>
                  <p className="mt-1 text-muted">
                    Status: <strong>{telemetry.connection_status}</strong> · Error Rate:{" "}
                    <strong>{telemetry.error_rate_pct}%</strong>
                  </p>
                  <p className="mt-1 text-[11px] text-muted">
                    Last Heartbeat:{" "}
                    {telemetry.last_heartbeat_at
                      ? new Date(telemetry.last_heartbeat_at).toLocaleString()
                      : "None"}
                  </p>
                </div>
                <div>
                  <p className="font-semibold text-foreground">
                    Behavior Baseline (Heuristic)
                  </p>
                  <p className="mt-1 text-muted">
                    Status: <strong>{telemetry.baseline.status}</strong> (24h:{" "}
                    {telemetry.baseline.recent_24h_calls}, 7d avg:{" "}
                    {telemetry.baseline.rolling_daily_avg})
                  </p>
                  <p className="mt-1 text-[10px] text-subtle">{telemetry.baseline.note}</p>
                </div>
              </div>
            </Card>
          )}

          <Card className="mb-5 p-5">
            <div className="grid gap-4 text-xs md:grid-cols-3">
              <div>
                <span className="text-muted">Registered Tools</span>
                <p className="mt-1 font-mono text-foreground">
                  {agent.registered_tools.join(", ") || "None"}
                </p>
              </div>
              <div>
                <span className="text-muted">Allowed Operations</span>
                <p className="mt-1 font-mono text-foreground">
                  {agent.allowed_operations.length
                    ? agent.allowed_operations.join(", ")
                    : "Governed by global SecurityPolicy"}
                </p>
              </div>
              <div>
                <span className="text-muted">Framework / Owner</span>
                <p className="mt-1 text-foreground">
                  {String(agent.policy_config?.integration_framework || "Custom / SDK")} ·{" "}
                  {agent.owner_email || "—"}
                </p>
              </div>
            </div>
          </Card>

          <Card>
            <SectionHeader
              title="Execution Activity"
              description="Tool calls submitted by this agent and enforced by AgentShield"
            />
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-surface-subtle text-[11px] text-muted">
                  <tr>
                    <th className="px-5 py-2.5 font-medium">Action</th>
                    <th className="px-5 py-2.5 font-medium">Operation</th>
                    <th className="px-5 py-2.5 font-medium">Origin</th>
                    <th className="px-5 py-2.5 font-medium">Decision</th>
                    <th className="px-5 py-2.5 font-medium">Latency</th>
                    <th className="px-5 py-2.5 font-medium">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {actions.length ? (
                    actions.map((act) => (
                      <tr key={act.id} className="h-10 hover:bg-surface-hover">
                        <td className="px-5 py-2 font-mono text-[11px]">
                          <Link
                            href={`/traces?action=${act.action_code}`}
                            className="text-[#C62828] hover:underline dark:text-[#f87171]"
                          >
                            {act.action_code}
                          </Link>
                        </td>
                        <td className="px-5 py-2 font-mono text-[11px] text-foreground">
                          {act.tool_name}.{act.operation}
                        </td>
                        <td className="px-5 py-2 text-muted">
                          {act.origin_source_type}
                        </td>
                        <td className="px-5 py-2">
                          <DecisionBadge decision={act.decision} />
                        </td>
                        <td className="tabular-nums px-5 py-2 font-mono text-muted">
                          {act.latency_ms} ms
                        </td>
                        <td className="px-5 py-2 text-muted">
                          {act.created_at
                            ? new Date(act.created_at).toLocaleString()
                            : "—"}
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={6}>
                        <EmptyState
                          title="No tool calls from this agent yet"
                          description="Use the issued API key in your LangGraph or Python agent to submit calls."
                        />
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}

      <ConfirmDialog
        open={Boolean(confirmMode)}
        title={confirmMode === "revoke" ? "Revoke Agent Credential?" : "Rotate Agent API Key?"}
        description={
          confirmMode === "revoke"
            ? "This immediately blocks the agent from authenticating with AgentShield Gateway."
            : "This invalidates the old credential immediately and generates a new key."
        }
        confirmLabel={confirmMode === "revoke" ? "Revoke" : "Rotate Key"}
        variant={confirmMode === "revoke" ? "danger" : "primary"}
        loading={rotateMutation.isPending || revokeMutation.isPending}
        onCancel={() => setConfirmMode(null)}
        onConfirm={() => {
          if (confirmMode === "rotate") rotateMutation.mutate();
          else if (confirmMode === "revoke") revokeMutation.mutate();
        }}
      />
    </AppShell>
  );
}
