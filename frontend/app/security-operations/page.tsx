"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  Activity,
  MessageSquarePlus,
  Radio,
  RefreshCw,
  ShieldAlert,
  Siren,
  Wifi,
  WifiOff,
  Zap,
} from "lucide-react";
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
import { Button, Card, DecisionBadge, EmptyState, MetricTile, SectionHeader } from "@/components/ui/primitives";
import { apiFetch, getAuthToken, getWebSocketBase } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import {
  ExternalAgent,
  GatewayActionTrace,
  SecurityIncidentItem,
  SecurityMonitorEvent,
} from "@/types";

type SecOpsTab = "stream" | "incidents" | "responses" | "traces";

export default function SecurityOperationsPage() {
  const { toast } = useToast();
  const [tab, setTab] = useState<SecOpsTab>("stream");
  const [search, setSearch] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [wsConnected, setWsConnected] = useState(false);
  const [streamEvents, setStreamEvents] = useState<SecurityMonitorEvent[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState("");
  const currentUser = useMemo(() => readStoredUser(), []);
  const canSuspend = hasUserPermission(currentUser, "can_suspend_agents");

  const eventsQuery = useQuery<{ total: number; items: SecurityMonitorEvent[] }>({
    queryKey: ["secops-events", categoryFilter],
    queryFn: () =>
      apiFetch(
        `/api/v2/monitor/events?limit=120${categoryFilter ? `&event_category=${categoryFilter}` : ""}`
      ),
    refetchInterval: 8000,
  });

  const incidentsQuery = useQuery<{ total: number; items: SecurityIncidentItem[] }>({
    queryKey: ["secops-incidents"],
    queryFn: () => apiFetch("/api/v3/incidents"),
    refetchInterval: 15000,
  });

  const actionsQuery = useQuery<{ total: number; items: GatewayActionTrace[] }>({
    queryKey: ["secops-actions"],
    queryFn: () => apiFetch("/api/v2/gateway/actions?limit=100"),
    refetchInterval: 10000,
  });

  const agentsQuery = useQuery<{ items: ExternalAgent[] }>({
    queryKey: ["secops-agents"],
    queryFn: () => apiFetch("/api/v2/gateway/agents"),
    refetchInterval: 15000,
  });

  useEffect(() => {
    const token = getAuthToken();
    if (!token) return;
    const wsUrl = `${getWebSocketBase()}/api/v2/monitor/ws?token=${encodeURIComponent(token)}`;
    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(wsUrl);
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => setWsConnected(false);
      ws.onerror = () => setWsConnected(false);
      ws.onmessage = (msg) => {
        try {
          const ev = JSON.parse(msg.data) as SecurityMonitorEvent;
          setStreamEvents((prev) => [ev, ...prev.filter((p) => p.id !== ev.id)].slice(0, 60));
        } catch {
          // ignore invalid frame
        }
      };
    } catch {
      setWsConnected(false);
    }
    return () => {
      if (ws && ws.readyState === WebSocket.OPEN) ws.close();
    };
  }, []);

  const statusMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      apiFetch<SecurityIncidentItem>(`/api/v3/incidents/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      }),
    onSuccess: (updated) => {
      incidentsQuery.refetch();
      toast({ title: `Incident ${updated.incident_code} -> ${updated.status}`, kind: "success" });
    },
    onError: (err: Error) =>
      toast({ title: "Status update failed", description: err.message, kind: "error" }),
  });

  const noteMutation = useMutation({
    mutationFn: ({ id, note }: { id: string; note: string }) =>
      apiFetch<SecurityIncidentItem>(`/api/v3/incidents/${id}/notes`, {
        method: "POST",
        body: JSON.stringify({ note }),
      }),
    onSuccess: () => {
      setNoteDraft("");
      incidentsQuery.refetch();
      toast({ title: "Investigation note saved", kind: "success" });
    },
    onError: (err: Error) =>
      toast({ title: "Note failed", description: err.message, kind: "error" }),
  });

  const agentControlMutation = useMutation({
    mutationFn: ({ id, action }: { id: string; action: "suspend" | "reactivate" }) =>
      apiFetch(`/api/v2/gateway/agent/${id}/${action}`, {
        method: "POST",
        body: action === "suspend" ? JSON.stringify({ reason: "SOC automated/manual response containment" }) : undefined,
      }),
    onSuccess: (_d, vars) => {
      agentsQuery.refetch();
      eventsQuery.refetch();
      toast({
        title: vars.action === "suspend" ? "Agent Quarantined" : "Agent Restored",
        kind: vars.action === "suspend" ? "info" : "success",
      });
    },
    onError: (err: Error) =>
      toast({ title: "Response action failed", description: err.message, kind: "error" }),
  });

  const mergedEvents = useMemo(() => {
    const map = new Map<string, SecurityMonitorEvent>();
    for (const e of [...streamEvents, ...(eventsQuery.data?.items || [])]) {
      if (!map.has(e.id)) map.set(e.id, e);
    }
    return Array.from(map.values()).filter((e) => {
      if (categoryFilter && e.event_category !== categoryFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          e.title.toLowerCase().includes(q) ||
          e.summary.toLowerCase().includes(q) ||
          e.event_type.toLowerCase().includes(q) ||
          (e.action_code || "").toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [streamEvents, eventsQuery.data, categoryFilter, search]);

  const responseHistory = useMemo(() => {
    const responseTypes = new Set([
      "AGENT_AUTO_QUARANTINED",
      "AGENT_SUSPENDED",
      "AGENT_REACTIVATED",
      "AGENT_REVOKED",
      "REPLAY_ATTACK_BLOCKED",
      "CROSS_TENANT_KEY_MISUSE",
      "AGENT_TOKEN_REVOKED",
    ]);
    return mergedEvents.filter(
      (e) => responseTypes.has(e.event_type) || e.event_category === "AGENT_LIFECYCLE" || e.decision === "BLOCK"
    );
  }, [mergedEvents]);

  const incidents = incidentsQuery.data?.items || [];
  const activeIncident = incidents.find((i) => i.id === selectedIncidentId) || incidents[0];

  const eventColumns: Array<DataColumn<SecurityMonitorEvent>> = [
    {
      key: "cat",
      header: "Category / Type",
      sortValue: (e) => e.event_type,
      render: (e) => (
        <div>
          <p className="font-mono text-[11px] font-semibold text-foreground">{e.event_type}</p>
          <p className="text-[10px] text-subtle">{e.event_category}</p>
        </div>
      ),
    },
    {
      key: "title",
      header: "Event Detail",
      render: (e) => (
        <div>
          <p className="font-medium text-foreground">{e.title}</p>
          <p className="line-clamp-1 text-[11px] text-muted">{e.summary}</p>
        </div>
      ),
    },
    {
      key: "severity",
      header: "Severity",
      sortValue: (e) => e.severity,
      render: (e) => <DecisionBadge decision={e.severity} />,
    },
    {
      key: "decision",
      header: "Decision",
      sortValue: (e) => e.decision || "",
      render: (e) => <DecisionBadge decision={e.decision || "INFO"} />,
    },
    {
      key: "created_at",
      header: "Timestamp",
      sortValue: (e) => e.created_at || "",
      render: (e) => (
        <span className="whitespace-nowrap text-muted">
          {e.created_at ? new Date(e.created_at).toLocaleString() : "—"}
        </span>
      ),
    },
  ];

  const traceColumns: Array<DataColumn<GatewayActionTrace>> = [
    {
      key: "action_code",
      header: "Action Code",
      sortValue: (t) => t.action_code,
      render: (t) => (
        <Link href={`/traces?action=${t.action_code}`} className="font-mono font-semibold text-[#C62828] hover:underline">
          {t.action_code}
        </Link>
      ),
    },
    {
      key: "agent",
      header: "Agent",
      sortValue: (t) => t.agent_name,
      render: (t) => <span className="text-foreground">{t.agent_name}</span>,
    },
    {
      key: "op",
      header: "Operation",
      sortValue: (t) => `${t.tool_name}.${t.operation}`,
      render: (t) => (
        <span className="font-mono text-[11px] text-foreground">
          {t.tool_name}.{t.operation}
        </span>
      ),
    },
    {
      key: "decision",
      header: "Decision",
      sortValue: (t) => t.decision || "PENDING",
      render: (t) => <DecisionBadge decision={t.decision} />,
    },
    {
      key: "latency",
      header: "Latency",
      align: "right",
      sortValue: (t) => t.latency_ms,
      render: (t) => <span className="font-mono text-muted">{t.latency_ms} ms</span>,
    },
  ];

  return (
    <AppShell
      title="Security Operations"
      subtitle="Live security event stream, clustered incident investigations, automated containment history, and trace drilldowns"
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold ${
              wsConnected
                ? "border-[#15803D]/30 bg-[#15803D]/10 text-[#15803D]"
                : "border-border bg-surface text-muted"
            }`}
          >
            {wsConnected ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
            {wsConnected ? "Live WS Active" : "8s Poll Fallback"}
          </span>
          <Link href="/live-monitor">
            <Button variant="secondary" size="sm">
              Full Monitor View
            </Button>
          </Link>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              eventsQuery.refetch();
              incidentsQuery.refetch();
              actionsQuery.refetch();
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Sync SecOps
          </Button>
        </div>
      }
    >
      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Security Events"
          value={mergedEvents.length}
          tone="primary"
          icon={<Radio className="h-4 w-4" />}
          loading={eventsQuery.isLoading}
        />
        <MetricTile
          label="Open Incidents"
          value={incidents.filter((i) => i.status !== "RESOLVED").length}
          tone="danger"
          icon={<Siren className="h-4 w-4" />}
          loading={incidentsQuery.isLoading}
        />
        <MetricTile
          label="Automated / Block Responses"
          value={responseHistory.length}
          tone="warning"
          icon={<Zap className="h-4 w-4" />}
          loading={eventsQuery.isLoading}
        />
        <MetricTile
          label="Recent Execution Traces"
          value={actionsQuery.data?.items?.length ?? 0}
          tone="neutral"
          icon={<Activity className="h-4 w-4" />}
          loading={actionsQuery.isLoading}
        />
      </div>

      {eventsQuery.isError && (
        <div className="mb-5">
          <ErrorState
            message={(eventsQuery.error as Error).message}
            onRetry={() => eventsQuery.refetch()}
          />
        </div>
      )}

      <PageTabs
        active={tab}
        onChange={setTab}
        tabs={[
          { key: "stream", label: "Security Events", badge: mergedEvents.length, icon: Radio },
          { key: "incidents", label: "Incident Investigation", badge: incidents.length, icon: Siren },
          { key: "responses", label: "Automated Responses & Containment", badge: responseHistory.length, icon: ShieldAlert },
          { key: "traces", label: "Execution Traces", icon: Activity },
        ]}
      />

      {tab === "stream" && (
        <>
          <FilterToolbar
            search={search}
            onSearchChange={setSearch}
            searchPlaceholder="Search events, action codes, summaries..."
            hasActiveFilters={Boolean(categoryFilter)}
            onClear={() => {
              setSearch("");
              setCategoryFilter("");
            }}
            filters={
              <select
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
              >
                <option value="">All Categories</option>
                <option value="RUNTIME_ACTION_PROTECTION">RUNTIME_ACTION_PROTECTION</option>
                <option value="CONTENT_MONITORING">CONTENT_MONITORING</option>
                <option value="THREAT_ALERT">THREAT_ALERT</option>
                <option value="AGENT_LIFECYCLE">AGENT_LIFECYCLE</option>
              </select>
            }
          />
          <DataTable
            rows={mergedEvents}
            columns={eventColumns}
            rowKey={(e) => e.id}
            loading={eventsQuery.isLoading}
            emptyTitle="No security events recorded"
          />
        </>
      )}

      {tab === "incidents" && (
        <div className="grid gap-5 lg:grid-cols-12">
          <Card className="lg:col-span-5">
            <SectionHeader
              title="Clustered Security Incidents"
              description="Click an incident to investigate timeline & notes"
            />
            {incidents.length === 0 ? (
              <EmptyState
                icon={<Siren className="h-5 w-5" />}
                title="No incidents clustered"
                description="Trigger blocked actions or Attack Lab scenarios to cluster high-risk events."
              />
            ) : (
              <div className="max-h-[540px] divide-y divide-border overflow-y-auto">
                {incidents.map((inc) => (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => setSelectedIncidentId(inc.id)}
                    className={`block w-full px-4 py-3 text-left ${
                      activeIncident?.id === inc.id
                        ? "bg-[#C62828]/8 shadow-[inset_2px_0_0_0_#C62828]"
                        : "hover:bg-surface-hover"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-[#C62828]">
                        {inc.incident_code}
                      </span>
                      <div className="flex gap-1">
                        <DecisionBadge decision={inc.severity} />
                        <DecisionBadge decision={inc.status} />
                      </div>
                    </div>
                    <p className="mt-1 line-clamp-1 text-xs font-medium text-foreground">{inc.title}</p>
                  </button>
                ))}
              </div>
            )}
          </Card>

          <Card className="lg:col-span-7">
            {!activeIncident ? (
              <EmptyState
                icon={<Siren className="h-5 w-5" />}
                title="Select an incident"
                description="Review correlated blocked calls, status controls, and analyst notes."
              />
            ) : (
              <div>
                <SectionHeader
                  title={`${activeIncident.incident_code} — ${activeIncident.category}`}
                  description={activeIncident.title}
                  actions={
                    <div className="flex gap-1.5">
                      {(["OPEN", "INVESTIGATING", "RESOLVED"] as const).map((st) => (
                        <Button
                          key={st}
                          size="sm"
                          variant={activeIncident.status === st ? "primary" : "secondary"}
                          disabled={statusMutation.isPending}
                          onClick={() => statusMutation.mutate({ id: activeIncident.id, status: st })}
                        >
                          {st}
                        </Button>
                      ))}
                    </div>
                  }
                />
                <div className="space-y-4 p-5 text-xs">
                  <p className="text-muted">{activeIncident.summary}</p>
                  <div className="space-y-2">
                    <p className="font-semibold text-foreground">
                      Correlated Events ({activeIncident.timeline.length})
                    </p>
                    {activeIncident.timeline.map((ev, i) => (
                      <div key={`${ev.action_code}-${i}`} className="rounded-lg border border-border bg-surface-subtle p-2.5">
                        <div className="flex items-center justify-between">
                          <Link href={`/traces?action=${ev.action_code}`} className="font-mono font-semibold text-[#C62828] hover:underline">
                            {ev.action_code} · {ev.origin_source}
                          </Link>
                          <DecisionBadge decision={ev.decision} />
                        </div>
                        <p className="mt-1 text-muted">{ev.reason}</p>
                      </div>
                    ))}
                  </div>
                  <div className="space-y-2 border-t border-border pt-3">
                    <p className="font-semibold text-foreground">Analyst Investigation Notes</p>
                    {activeIncident.notes.map((n) => (
                      <div key={n.id} className="rounded border border-border bg-surface-subtle p-2.5">
                        <p className="font-mono text-[10px] text-subtle">{n.author_email}</p>
                        <p className="mt-0.5 text-foreground">{n.note}</p>
                      </div>
                    ))}
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={noteDraft}
                        onChange={(e) => setNoteDraft(e.target.value)}
                        placeholder="Add investigation finding..."
                        className="h-9 flex-1 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
                      />
                      <Button
                        size="sm"
                        disabled={noteDraft.trim().length < 2}
                        loading={noteMutation.isPending}
                        onClick={() => noteMutation.mutate({ id: activeIncident.id, note: noteDraft })}
                      >
                        <MessageSquarePlus className="h-3.5 w-3.5" />
                        Add Note
                      </Button>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </Card>
        </div>
      )}

      {tab === "responses" && (
        <div className="space-y-5">
          <Card>
            <SectionHeader
              title="Active Containment Controls"
              description="Automatic consecutive-block quarantine threshold and manual SOC suspend/reactivate controls"
            />
            <div className="divide-y divide-border">
              {(agentsQuery.data?.items || []).length === 0 ? (
                <p className="p-6 text-center text-xs text-muted">No registered agents to monitor.</p>
              ) : (
                (agentsQuery.data?.items || []).map((ag) => (
                  <div key={ag.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-xs">
                    <div>
                      <p className="font-semibold text-foreground">
                        {ag.name} <span className="font-mono text-muted">({ag.agent_code})</span>
                      </p>
                      <p className="text-[11px] text-muted">
                        Consecutive blocks: {ag.consecutive_blocks ?? 0}/{ag.max_consecutive_blocks ?? 5} ·{" "}
                        {ag.suspended_reason || "Normal execution"}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <DecisionBadge decision={ag.execution_state || ag.status} />
                      {canSuspend &&
                        (ag.status === "ACTIVE" && (ag.execution_state || "ACTIVE") === "ACTIVE" ? (
                          <Button
                            size="sm"
                            variant="danger"
                            loading={agentControlMutation.isPending}
                            onClick={() => agentControlMutation.mutate({ id: ag.id, action: "suspend" })}
                          >
                            Quarantine
                          </Button>
                        ) : (
                          ag.status === "ACTIVE" && (
                            <Button
                              size="sm"
                              variant="secondary"
                              loading={agentControlMutation.isPending}
                              onClick={() => agentControlMutation.mutate({ id: ag.id, action: "reactivate" })}
                            >
                              Restore
                            </Button>
                          )
                        ))}
                    </div>
                  </div>
                ))
              )}
            </div>
          </Card>

          <DataTable
            rows={responseHistory}
            columns={eventColumns}
            rowKey={(e) => e.id}
            loading={eventsQuery.isLoading}
            emptyTitle="No security responses triggered yet"
          />
        </div>
      )}

      {tab === "traces" && (
        <DataTable
          rows={actionsQuery.data?.items || []}
          columns={traceColumns}
          rowKey={(t) => t.id}
          loading={actionsQuery.isLoading}
          emptyTitle="No gateway execution traces recorded"
        />
      )}
    </AppShell>
  );
}
