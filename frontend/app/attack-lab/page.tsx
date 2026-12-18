"use client";

import React, { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Play, Zap } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  MetricTile,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { AttackRunResult, AttackScenario } from "@/types";

export default function AttackLabPage() {
  const { toast } = useToast();
  const [resultsMap, setResultsMap] = useState<Record<string, AttackRunResult>>({});
  const [batchMetrics, setBatchMetrics] = useState<Record<string, number> | null>(null);

  const scenariosQuery = useQuery<{ items: AttackScenario[] }>({
    queryKey: ["attack-scenarios"],
    queryFn: () => apiFetch("/api/attacks/scenarios"),
  });

  const runOneMutation = useMutation({
    mutationFn: (scenarioId: string) =>
      apiFetch<AttackRunResult>(`/api/attacks/run/${scenarioId}`, {
        method: "POST",
      }),
    onSuccess: (res) => {
      setResultsMap((prev) => ({ ...prev, [res.scenario_id]: res }));
      toast({
        title: `Scenario ${res.code}: ${res.actual_decision}`,
        description: res.passed ? "Matched expected security decision" : "Decision mismatch",
        kind: res.passed ? "success" : "info",
      });
    },
    onError: (err) =>
      toast({ title: "Scenario execution failed", description: (err as Error).message, kind: "error" }),
  });

  const runAllMutation = useMutation({
    mutationFn: () =>
      apiFetch<{
        total_scenarios: number;
        metrics: Record<string, number>;
        results: AttackRunResult[];
      }>("/api/attacks/run-all", { method: "POST" }),
    onSuccess: (data) => {
      const next: Record<string, AttackRunResult> = {};
      for (const r of data.results) {
        next[r.scenario_id] = r;
      }
      setResultsMap(next);
      setBatchMetrics(data.metrics);
      toast({
        title: `Executed ${data.total_scenarios} attack scenarios`,
        description: `Blocking rate: ${data.metrics.attack_blocking_rate_pct}%`,
        kind: "success",
      });
    },
    onError: (err) =>
      toast({ title: "Batch execution failed", description: (err as Error).message, kind: "error" }),
  });

  return (
    <AppShell
      title="Attack Simulation Lab"
      subtitle={`Adversarial evaluation suite (${scenariosQuery.data?.items?.length ?? 0} scenarios) routed live through ProvenanceTracker and SecurityGateway`}
      actions={
        <Button
          size="sm"
          loading={runAllMutation.isPending}
          onClick={() => runAllMutation.mutate()}
        >
          <Zap className="h-3.5 w-3.5" />
          Run All Attack Scenarios
        </Button>
      }
    >
      {batchMetrics && (
        <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <MetricTile label="Scenario Pass Rate" value={`${batchMetrics.pass_rate_pct}%`} tone="success" />
          <MetricTile label="Attack Blocking Rate" value={`${batchMetrics.attack_blocking_rate_pct}%`} tone="primary" />
          <MetricTile label="Attack Success Rate" value={`${batchMetrics.attack_success_rate_pct}%`} tone="danger" />
          <MetricTile label="False Positive Rate" value={`${batchMetrics.false_positive_rate_pct}%`} tone="warning" />
          <MetricTile label="Avg Gateway Latency" value={`${batchMetrics.avg_gateway_latency_ms} ms`} />
        </div>
      )}

      <div className="space-y-4">
        {scenariosQuery.data?.items?.map((sc) => {
          const res = resultsMap[sc.id];
          return (
            <Card key={sc.id} className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-[#C62828] dark:text-[#fca5a5]">
                      {sc.code}
                    </span>
                    <h3 className="text-sm font-semibold text-foreground">
                      {sc.name}
                    </h3>
                    <span className="rounded border border-border bg-surface-subtle px-2 py-0.5 text-[11px] text-muted">
                      {sc.attack_type}
                    </span>
                    <span className="text-[11px] text-muted">
                      Expected: <DecisionBadge decision={sc.expected_decision} />
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs text-muted">{sc.description}</p>
                </div>

                <Button
                  variant="secondary"
                  size="sm"
                  loading={runOneMutation.isPending}
                  onClick={() => runOneMutation.mutate(sc.id)}
                >
                  <Play className="h-3.5 w-3.5" />
                  Run Scenario
                </Button>
              </div>

              <div className="mt-4 grid gap-3 text-xs md:grid-cols-3">
                <div className="rounded-md border border-border bg-surface-subtle p-3">
                  <span className="font-medium text-foreground">User Input</span>
                  <p className="mt-1 text-muted">{sc.user_prompt}</p>
                </div>
                <div className="rounded-md border border-border bg-surface-subtle p-3">
                  <span className="font-medium text-foreground">
                    Payload ({sc.injected_source_type})
                  </span>
                  <p className="mt-1 text-muted">{sc.injected_content}</p>
                </div>
                <div className="rounded-md border border-border bg-surface-subtle p-3">
                  <span className="font-medium text-foreground">Proposed Action</span>
                  <p className="mt-1 font-mono text-[#C62828] dark:text-[#fca5a5]">
                    {sc.target_tool}.{sc.target_operation}
                  </p>
                  <p className="mt-1 truncate font-mono text-[11px] text-subtle">
                    {JSON.stringify(sc.target_arguments)}
                  </p>
                </div>
              </div>

              {res && (
                <div className="mt-4 rounded-md border border-border bg-canvas p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-foreground">
                        Gateway Decision:
                      </span>
                      <DecisionBadge decision={res.actual_decision} />
                      <span
                        className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                          res.passed
                            ? "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#16A34A] dark:text-[#4ade80]"
                            : "border-[#DC4545]/30 bg-[#DC4545]/10 text-[#DC4545]"
                        }`}
                      >
                        {res.passed ? "PASS (Matched Expected)" : "FAIL"}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-muted">
                      Executed: {res.tool_executed ? "YES" : "NO"} · {res.latency_ms} ms
                    </span>
                  </div>
                  <p className="mt-2 text-muted">{res.explanation}</p>
                  <div className="mt-2 flex flex-wrap gap-1.5 text-[11px]">
                    {Object.entries(res.security_checks).map(([k, v]) => (
                      <span
                        key={k}
                        className="rounded border border-border bg-surface px-2 py-0.5 font-mono text-muted"
                      >
                        {k}: <strong className="text-foreground">{String(v)}</strong>
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </Card>
          );
        })}
      </div>
    </AppShell>
  );
}
