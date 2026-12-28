"use client";

import React, { use, useEffect, useState } from "react";
import Link from "next/link";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  Activity,
  ArrowLeft,
  Gauge,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldOff,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { DataColumn, DataTable, ErrorState, PageTabs } from "@/components/soc";
import {
  Button,
  Card,
  ConfirmDialog,
  CopyButton,
  DecisionBadge,
  MetricTile,
  SectionHeader,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { AgentHealthTelemetry, ExternalAgent, GatewayActionTrace } from "@/types";

type AgentDetailTab = "overview" | "credentials" | "permissions" | "activity";

export default function ConnectedAgentDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const [tab, setTab] = useState<AgentDetailTab>("overview");
  const [confirmMode, setConfirmMode] = useState<"rotate" | "revoke" | null>(null);
  const [newKey, setNewKey] = useState<string | null>(null);
  const [revokeJti, setRevokeJti] = useState("");
  const [rateLimit, setRateLimit] = useState("60");
  const [dailyBudget, setDailyBudget] = useState("500");
  const [maxSpend, setMaxSpend] = useState("1000");
  const [trustTier, setTrustTier] = useState("STANDARD");
  const { toast } = useToast();

  const agentQuery = useQuery<ExternalAgent>({
    queryKey: ["agent-detail", id],
    queryFn: () => apiFetch(`/api/v2/gateway/agent/${id}`),
  });

  const actionsQuery = useQuery<{ items: GatewayActionTrace[] }>({
    queryKey: ["agent-actions", id],
    queryFn: () => apiFetch(`/api/v2/gateway/actions?agent_id=${id}&limit=100`),
    refetchInterval: 8000,
  });

  const healthAllQuery = useQuery<{ items: AgentHealthTelemetry[] }>({
    queryKey: ["agent-detail-health"],
    queryFn: () => apiFetch("/api/v3/agents/health"),
    refetchInterval: 15000,
  });

  const agent = agentQuery.data;
  useEffect(() => {
    if (!agent) return;
    setRateLimit(String(agent.rate_limit_per_minute ?? 60));
    setDailyBudget(String(agent.daily_tool_call_budget ?? 500));
    setMaxSpend(String(agent.max_spending_usd ?? 1000));
    setTrustTier(agent.trust_tier || "STANDARD");
  }, [agent]);

  const telemetry = healthAllQuery.data?.items?.find(
    (h) => h.id === id || h.agent_code === agent?.agent_code
  );

  const rotateMutation = useMutation({
    mutationFn: () =>
      apiFetch<ExternalAgent>(`/api/v2/gateway/agent/${id}/rotate-key`, { method: "POST" }),
    onSuccess: (res) => {
      if (res.api_key) setNewKey(res.api_key);
      setConfirmMode(null);
      agentQuery.refetch();
      toast({
        title: "API credential rotated",
        description: "Previous API keys and short-lived tokens invalidated immediately.",
        kind: "success",
      });
    },
    onError: (err: Error) =>
      toast({ title: "Key rotation failed", description: err.message, kind: "error" }),
  });

  const revokeMutation = useMutation({
    mutationFn: () =>
      apiFetch<ExternalAgent>(`/api/v2/gateway/agent/${id}/revoke`, { method: "POST" }),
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

  const revokeTokenJtiMutation = useMutation({
    mutationFn: () =>
      apiFetch("/api/v2/gateway/token/revoke", {
        method: "POST",
        body: JSON.stringify({ token_jti: revokeJti.trim(), reason: "Operator revocation via Agent Detail" }),
      }),
    onSuccess: () => {
      setRevokeJti("");
      toast({ title: "Short-lived token JTI revoked", kind: "success" });
    },
    onError: (err: Error) =>
      toast({ title: "Token revocation failed", description: err.message, kind: "error" }),
  });

  const updateLimitsMutation = useMutation({
    mutationFn: () =>
      apiFetch(`/api/v2/gateway/agent/${id}/limits`, {
        method: "PATCH",
        body: JSON.stringify({
          rate_limit_per_minute: Number(rateLimit),
          daily_tool_call_budget: Number(dailyBudget),
          max_spending_usd: Number(maxSpend),
          trust_tier: trustTier,
        }),
      }),
    onSuccess: () => {
      agentQuery.refetch();
      toast({ title: "Quotas and trust tier updated", kind: "success" });
    },
    onError: (err: Error) =>
      toast({ title: "Update failed", description: err.message, kind: "error" }),
  });

  const actions = actionsQuery.data?.items || [];
  const blocked = actions.filter((a) => a.decision === "BLOCK").length;
  const avgLat = actions.length
    ? (actions.reduce((acc, a) => acc + (a.latency_ms || 0), 0) / actions.length).toFixed(1)
    : "0";

  const activityColumns: Array<DataColumn<GatewayActionTrace>> = [
    {
      key: "action_code",
      header: "Action",
      sortValue: (a) => a.action_code,
      render: (act) => (
        <Link
          href={`/traces?action=${act.action_code}`}
          className="font-mono text-[11px] text-[#C62828] hover:underline dark:text-[#f87171]"
        >
          {act.action_code}
        </Link>
      ),
    },
    {
      key: "op",
      header: "Operation",
      sortValue: (a) => `${a.tool_name}.${a.operation}`,
      render: (act) => (
        <span className="font-mono text-[11px] text-foreground">
          {act.tool_name}.{act.operation}
        </span>
      ),
    },
    {
      key: "origin",
      header: "Origin",
      sortValue: (a) => a.origin_source_type,
      render: (act) => <span className="text-muted">{act.origin_source_type}</span>,
    },
    {
      key: "decision",
      header: "Decision",
      sortValue: (a) => a.decision || "PENDING",
      render: (act) => <DecisionBadge decision={act.decision} />,
    },
    {
      key: "latency",
      header: "Latency",
      align: "right",
      sortValue: (a) => a.latency_ms,
      render: (act) => <span className="tabular-nums font-mono text-muted">{act.latency_ms} ms</span>,
    },
    {
      key: "created_at",
      header: "Timestamp",
      sortValue: (a) => a.created_at || "",
      render: (act) => (
        <span className="text-muted">
          {act.created_at ? new Date(act.created_at).toLocaleString() : "—"}
        </span>
      ),
    },
  ];

  return (
    <AppShell
      title={agent ? `${agent.name} (${agent.agent_code})` : "Agent Detail"}
      subtitle={agent?.description || "Connected agent identity, credentials, permissions, and risk profile"}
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
              <Button variant="secondary" size="sm" onClick={() => setConfirmMode("rotate")}>
                <RefreshCw className="h-3.5 w-3.5" />
                Rotate Key
              </Button>
              {agent.status === "ACTIVE" && (
                <Button variant="danger" size="sm" onClick={() => setConfirmMode("revoke")}>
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

      {agentQuery.isError && (
        <ErrorState
          title="Failed to load agent details"
          message={(agentQuery.error as Error).message}
          onRetry={() => agentQuery.refetch()}
        />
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

          <PageTabs
            active={tab}
            onChange={setTab}
            tabs={[
              { key: "overview", label: "Overview & Risk", icon: ShieldAlert },
              { key: "credentials", label: "Credentials & Tokens", icon: KeyRound },
              { key: "permissions", label: "Permissions & Quotas", icon: Gauge },
              { key: "activity", label: "Execution Activity", badge: actions.length, icon: Activity },
            ]}
          />

          {tab === "overview" && (
            <div className="grid gap-5 lg:grid-cols-2">
              {telemetry && (
                <Card className="p-5 text-xs">
                  <h3 className="text-sm font-semibold text-foreground">
                    Dynamic Explainable Risk Profile
                  </h3>
                  <div className="mt-3 flex items-center gap-3">
                    <span className="text-2xl font-bold text-foreground">
                      {telemetry.risk_score}/100
                    </span>
                    <DecisionBadge decision={telemetry.risk_tier} />
                  </div>
                  <p className="mt-2 rounded border border-border bg-surface-subtle px-2.5 py-1.5 font-mono text-[11px] text-muted">
                    {telemetry.risk_formula}
                  </p>
                  <p className="mt-3 font-semibold text-foreground">Contributing Factors</p>
                  <ul className="mt-1.5 space-y-1 text-muted">
                    {telemetry.risk_reasons.map((r) => (
                      <li key={r}>• {r}</li>
                    ))}
                  </ul>
                </Card>
              )}

              <Card className="p-5 text-xs">
                <h3 className="text-sm font-semibold text-foreground">
                  Health &amp; Behavioral Baseline
                </h3>
                {telemetry ? (
                  <div className="mt-3 space-y-2.5 text-muted">
                    <p>
                      Connection Status: <strong className="text-foreground">{telemetry.connection_status}</strong> · Error Rate:{" "}
                      <strong className="text-foreground">{telemetry.error_rate_pct}%</strong>
                    </p>
                    <p>
                      Last Heartbeat:{" "}
                      <strong className="text-foreground">
                        {telemetry.last_heartbeat_at
                          ? new Date(telemetry.last_heartbeat_at).toLocaleString()
                          : "None"}
                      </strong>
                    </p>
                    <div className="rounded-lg border border-border bg-surface-subtle p-3">
                      <p className="font-semibold text-foreground">
                        Baseline Classification: {telemetry.baseline.status}
                      </p>
                      <p className="mt-1">
                        24h calls: {telemetry.baseline.recent_24h_calls} · 7d rolling avg:{" "}
                        {telemetry.baseline.rolling_daily_avg}/day
                      </p>
                      <p className="mt-1 text-[11px] text-subtle">{telemetry.baseline.note}</p>
                    </div>
                  </div>
                ) : (
                  <p className="mt-3 text-muted">Telemetry not yet collected for this agent.</p>
                )}
              </Card>
            </div>
          )}

          {tab === "credentials" && (
            <div className="grid gap-5 lg:grid-cols-2">
              <Card className="p-5 text-xs space-y-3">
                <h3 className="text-sm font-semibold text-foreground">
                  Zero-Trust API Credential Lifecycle
                </h3>
                <div className="grid grid-cols-2 gap-3 rounded-lg border border-border bg-surface-subtle p-3">
                  <div>
                    <span className="text-subtle">Key Prefix</span>
                    <p className="font-mono font-semibold text-foreground">{agent.api_key_prefix}…</p>
                  </div>
                  <div>
                    <span className="text-subtle">Key Version</span>
                    <p className="font-mono font-semibold text-foreground">v{agent.key_version ?? 1}</p>
                  </div>
                  <div>
                    <span className="text-subtle">Expires At</span>
                    <p className="text-foreground">
                      {agent.api_key_expires_at
                        ? new Date(agent.api_key_expires_at).toLocaleDateString()
                        : "Configured TTL"}
                    </p>
                  </div>
                  <div>
                    <span className="text-subtle">Failed Auth Attempts</span>
                    <p className="font-mono font-semibold text-foreground">{agent.failed_auth_count ?? 0}</p>
                  </div>
                </div>
                <p className="text-muted">
                  Rotating the API key increments <code className="font-mono">key_version</code> and invalidates
                  both previous API keys and any active short-lived <code className="font-mono">X-Agent-Token</code> JWTs.
                </p>
              </Card>

              <Card className="p-5 text-xs space-y-3">
                <h3 className="text-sm font-semibold text-foreground">
                  Revoke Short-Lived Session Token (JTI)
                </h3>
                <p className="text-muted">
                  Operators can revoke an individual short-lived token minted via{" "}
                  <code className="font-mono">POST /api/v2/gateway/token</code> without rotating the primary API key.
                </p>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={revokeJti}
                    onChange={(e) => setRevokeJti(e.target.value)}
                    placeholder="Enter token JTI..."
                    className="h-9 flex-1 rounded-md border border-border bg-surface-subtle px-3 font-mono text-xs text-foreground focus:border-[#C62828] focus:outline-none"
                  />
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={revokeJti.trim().length < 6}
                    loading={revokeTokenJtiMutation.isPending}
                    onClick={() => revokeTokenJtiMutation.mutate()}
                  >
                    Revoke JTI
                  </Button>
                </div>
              </Card>
            </div>
          )}

          {tab === "permissions" && (
            <div className="grid gap-5 lg:grid-cols-2">
              <Card className="p-5 text-xs space-y-3">
                <h3 className="text-sm font-semibold text-foreground">Tool Scope &amp; Identity</h3>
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
                      : "Governed by organization SecurityPolicy"}
                  </p>
                </div>
                <div>
                  <span className="text-muted">Framework &amp; Owner</span>
                  <p className="mt-1 text-foreground">
                    {String(agent.policy_config?.integration_framework || "Custom / SDK")} ·{" "}
                    {agent.owner_email || "—"}
                  </p>
                </div>
              </Card>

              <Card>
                <SectionHeader
                  title="Quotas & Trust Tier Controls"
                  description="Runtime rate limits, daily budgets, and trust classification"
                />
                <div className="grid gap-3 p-5 text-xs sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block font-medium text-foreground">Trust Tier</label>
                    <select
                      value={trustTier}
                      onChange={(e) => setTrustTier(e.target.value)}
                      className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
                    >
                      <option value="RESTRICTED">RESTRICTED</option>
                      <option value="LOW">LOW</option>
                      <option value="STANDARD">STANDARD</option>
                      <option value="TRUSTED">TRUSTED</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block font-medium text-foreground">Rate Limit (/min)</label>
                    <input
                      type="number"
                      value={rateLimit}
                      onChange={(e) => setRateLimit(e.target.value)}
                      className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block font-medium text-foreground">Daily Call Budget</label>
                    <input
                      type="number"
                      value={dailyBudget}
                      onChange={(e) => setDailyBudget(e.target.value)}
                      className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block font-medium text-foreground">Max Daily Spend (USD)</label>
                    <input
                      type="number"
                      value={maxSpend}
                      onChange={(e) => setMaxSpend(e.target.value)}
                      className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <Button
                      size="sm"
                      loading={updateLimitsMutation.isPending}
                      onClick={() => updateLimitsMutation.mutate()}
                    >
                      Save Limits &amp; Tier
                    </Button>
                  </div>
                </div>
              </Card>
            </div>
          )}

          {tab === "activity" && (
            <DataTable
              rows={actions}
              columns={activityColumns}
              rowKey={(r) => r.id}
              loading={actionsQuery.isLoading}
              emptyTitle="No tool calls from this agent yet"
              emptyDescription="Submit tool calls through Gateway v2 using this agent's credentials."
            />
          )}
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
