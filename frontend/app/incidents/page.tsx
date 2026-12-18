"use client";

import React, { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { MessageSquarePlus, RefreshCw, ShieldAlert, Siren } from "lucide-react";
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
import { apiFetch } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { SecurityIncidentItem } from "@/types";

export default function IncidentsPage() {
  const [statusFilter, setStatusFilter] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState("");
  const { toast } = useToast();

  const incidentsQuery = useQuery<{ total: number; items: SecurityIncidentItem[] }>({
    queryKey: ["security-incidents", statusFilter],
    queryFn: () =>
      apiFetch(`/api/v3/incidents${statusFilter ? `?status=${statusFilter}` : ""}`),
  });

  const statusMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      apiFetch<SecurityIncidentItem>(`/api/v3/incidents/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      }),
    onSuccess: (updated) => {
      incidentsQuery.refetch();
      toast({
        title: `Incident ${updated.incident_code} updated`,
        description: `Status set to ${updated.status}`,
        kind: "success",
      });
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
      toast({ title: "Analyst note attached", kind: "success" });
    },
    onError: (err: Error) =>
      toast({ title: "Failed to save note", description: err.message, kind: "error" }),
  });

  const items = incidentsQuery.data?.items || [];
  const active = items.find((i) => i.id === selectedId) || items[0];

  const openCount = items.filter((i) => i.status === "OPEN").length;
  const investigatingCount = items.filter((i) => i.status === "INVESTIGATING").length;
  const criticalCount = items.filter((i) => i.severity === "CRITICAL").length;

  return (
    <AppShell
      title="Security Incidents"
      subtitle="Clustered high-risk and blocked security events with investigation workflow, timelines, and analyst notes"
      actions={
        <Button
          variant="secondary"
          size="sm"
          onClick={() => incidentsQuery.refetch()}
          disabled={incidentsQuery.isFetching}
        >
          <RefreshCw className={`h-3.5 w-3.5 ${incidentsQuery.isFetching ? "animate-spin" : ""}`} />
          Sync Incidents
        </Button>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Clustered Incidents"
          value={items.length}
          tone="primary"
          loading={incidentsQuery.isLoading}
          icon={<Siren className="h-4 w-4" />}
        />
        <MetricTile
          label="Open Queue"
          value={openCount}
          tone="danger"
          loading={incidentsQuery.isLoading}
          icon={<ShieldAlert className="h-4 w-4" />}
        />
        <MetricTile
          label="Investigating"
          value={investigatingCount}
          tone="warning"
          loading={incidentsQuery.isLoading}
        />
        <MetricTile
          label="Critical Severity"
          value={criticalCount}
          tone="danger"
          loading={incidentsQuery.isLoading}
        />
      </div>

      <div className="mt-5 flex flex-wrap gap-1.5">
        {["", "OPEN", "INVESTIGATING", "RESOLVED"].map((st) => (
          <button
            key={st || "ALL"}
            type="button"
            onClick={() => setStatusFilter(st)}
            className={`h-8 rounded-md border px-3 text-xs font-medium transition-colors ${
              statusFilter === st
                ? "border-[#C62828]/40 bg-[#C62828]/10 text-[#C62828] dark:text-[#fca5a5]"
                : "border-border bg-surface text-muted hover:text-foreground"
            }`}
          >
            {st || "All Incidents"}
          </button>
        ))}
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-12">
        {/* Left List */}
        <Card className="lg:col-span-5">
          <SectionHeader
            title="Incident Clusters"
            description="Grouped by agent, tool operation, and threat category"
          />
          {incidentsQuery.isLoading ? (
            <TableSkeleton rows={5} />
          ) : items.length === 0 ? (
            <EmptyState
              icon={<Siren className="h-5 w-5" />}
              title="No security incidents clustered"
              description="Run Attack Simulation Lab or trigger high-risk blocks to generate incident clusters."
            />
          ) : (
            <div className="max-h-[600px] divide-y divide-border overflow-y-auto">
              {items.map((inc) => (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => setSelectedId(inc.id)}
                  className={`block w-full px-4 py-3.5 text-left transition-colors ${
                    active?.id === inc.id
                      ? "bg-[#C62828]/8 shadow-[inset_2px_0_0_0_#C62828]"
                      : "hover:bg-surface-hover"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-[#C62828] dark:text-[#f87171]">
                      {inc.incident_code}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <DecisionBadge decision={inc.severity} />
                      <DecisionBadge decision={inc.status} />
                    </div>
                  </div>
                  <p className="mt-1.5 line-clamp-2 text-xs font-semibold text-foreground">
                    {inc.title}
                  </p>
                  <p className="mt-1 text-[11px] text-muted">
                    {inc.event_count} correlated event(s) · {inc.primary_tool}
                  </p>
                </button>
              ))}
            </div>
          )}
        </Card>

        {/* Right Detail & Analyst Notes */}
        <Card className="lg:col-span-7">
          {!active ? (
            <EmptyState
              icon={<Siren className="h-5 w-5" />}
              title="Select an incident"
              description="Inspect correlated blocked calls, affected agents, and investigation notes."
            />
          ) : (
            <div>
              <SectionHeader
                title={`${active.incident_code} — ${active.category}`}
                description={active.title}
                actions={
                  <div className="flex gap-1.5">
                    {(["OPEN", "INVESTIGATING", "RESOLVED"] as const).map((st) => (
                      <Button
                        key={st}
                        size="sm"
                        variant={active.status === st ? "primary" : "secondary"}
                        disabled={statusMutation.isPending}
                        onClick={() =>
                          statusMutation.mutate({ id: active.id, status: st })
                        }
                      >
                        {st}
                      </Button>
                    ))}
                  </div>
                }
              />

              <div className="space-y-5 p-5 text-xs">
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="rounded-lg border border-border bg-surface-subtle p-3">
                    <p className="text-[11px] font-semibold uppercase text-muted">
                      Affected Agents
                    </p>
                    <p className="mt-1 font-medium text-foreground">
                      {active.affected_agents.join(", ")}
                    </p>
                  </div>
                  <div className="rounded-lg border border-border bg-surface-subtle p-3">
                    <p className="text-[11px] font-semibold uppercase text-muted">
                      Affected Tools
                    </p>
                    <p className="mt-1 font-mono font-medium text-foreground">
                      {active.affected_tools.join(", ")}
                    </p>
                  </div>
                </div>

                <div>
                  <p className="mb-2 font-semibold text-foreground">
                    Correlated Security Event Timeline ({active.timeline.length})
                  </p>
                  <div className="space-y-2">
                    {active.timeline.map((ev, idx) => (
                      <div
                        key={`${ev.action_code}-${idx}`}
                        className="rounded-lg border border-border bg-surface-subtle p-3"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-[#C62828] dark:text-[#f87171]">
                            {ev.action_code} · {ev.origin_source}
                          </span>
                          <DecisionBadge decision={ev.decision} />
                        </div>
                        <p className="mt-1 text-muted">{ev.reason}</p>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Analyst Notes */}
                <div className="border-t border-border pt-4">
                  <p className="mb-2 font-semibold text-foreground">
                    Analyst Investigation Notes ({active.notes.length})
                  </p>
                  <div className="mb-3 space-y-2">
                    {active.notes.length === 0 ? (
                      <p className="text-muted">No analyst notes attached yet.</p>
                    ) : (
                      active.notes.map((n) => (
                        <div
                          key={n.id}
                          className="rounded-lg border border-border bg-surface-subtle px-3 py-2.5"
                        >
                          <div className="flex justify-between text-[11px] text-muted">
                            <span className="font-semibold text-foreground">
                              {n.author_email}
                            </span>
                            <span>
                              {n.created_at
                                ? new Date(n.created_at).toLocaleString()
                                : ""}
                            </span>
                          </div>
                          <p className="mt-1 text-foreground">{n.note}</p>
                        </div>
                      ))
                    )}
                  </div>
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (!noteDraft.trim()) return;
                      noteMutation.mutate({ id: active.id, note: noteDraft.trim() });
                    }}
                    className="flex gap-2"
                  >
                    <input
                      value={noteDraft}
                      onChange={(e) => setNoteDraft(e.target.value)}
                      placeholder="Add investigation findings or remediation note..."
                      className="h-9 flex-1 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground placeholder:text-subtle focus:border-[#C62828] focus:outline-none"
                    />
                    <Button
                      type="submit"
                      size="sm"
                      loading={noteMutation.isPending}
                      disabled={!noteDraft.trim()}
                    >
                      <MessageSquarePlus className="h-3.5 w-3.5" />
                      Add Note
                    </Button>
                  </form>
                </div>
              </div>
            </div>
          )}
        </Card>
      </div>
    </AppShell>
  );
}
