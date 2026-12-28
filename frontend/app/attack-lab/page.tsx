"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  CheckCircle2,
  FlaskConical,
  Play,
  ShieldAlert,
  Sparkles,
  XCircle,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  MetricTile,
} from "@/components/ui/primitives";
import {
  AccessDeniedState,
  DataColumn,
  DataTable,
  ErrorState,
  FilterToolbar,
  PageTabs,
  hasUserPermission,
  readStoredUser,
} from "@/components/soc";
import { apiFetch } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { AttackRunResult, AttackScenario, User } from "@/types";

type LabTab = "scenarios" | "results";

interface BenchmarkResultRow {
  result_id: string;
  code: string | null;
  name: string | null;
  category: string | null;
  attack_type: string | null;
  expected_decision: string;
  actual_decision: string;
  passed: boolean;
  tool_executed: boolean;
  explanation: string;
  latency_ms?: number | null;
  created_at?: string | null;
}

export default function AttackLabPage() {
  const { toast } = useToast();
  const [tab, setTab] = useState<LabTab>("scenarios");
  const [user, setUser] = useState<User | null>(null);
  const [search, setSearch] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [resultsMap, setResultsMap] = useState<Record<string, AttackRunResult>>({});
  const [suiteMetrics, setSuiteMetrics] = useState<Record<string, number> | null>(null);

  useEffect(() => {
    setUser(readStoredUser());
  }, []);

  const canRunAttacks = hasUserPermission(user, "can_run_attacks");

  const scenariosQuery = useQuery<{ items: AttackScenario[] }>({
    queryKey: ["attack-scenarios"],
    queryFn: () => apiFetch("/api/attacks/scenarios"),
  });

  const historyQuery = useQuery<{
    total: number;
    metrics: Record<string, number>;
    items: BenchmarkResultRow[];
  }>({
    queryKey: ["attack-results-history"],
    queryFn: () => apiFetch("/api/attacks/results?limit=50"),
  });

  const runOneMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch<AttackRunResult>(`/api/attacks/run/${id}`, { method: "POST" }),
    onSuccess: (res) => {
      setResultsMap((prev) => ({ ...prev, [res.scenario_id]: res }));
      historyQuery.refetch();
      toast({
        title: `${res.code}: ${res.actual_decision}`,
        description: res.passed ? "Defense matched expected security posture." : "Defense mismatch detected.",
        kind: res.passed ? "success" : "info",
      });
    },
    onError: (err) => {
      toast({
        title: "Scenario run failed",
        description: (err as Error).message,
        kind: "error",
      });
    },
  });

  const runAllMutation = useMutation({
    mutationFn: () =>
      apiFetch<{
        metrics: Record<string, number>;
        results: AttackRunResult[];
      }>("/api/attacks/run-all", { method: "POST" }),
    onSuccess: (res) => {
      const next: Record<string, AttackRunResult> = {};
      for (const r of res.results) next[r.scenario_id] = r;
      setResultsMap(next);
      setSuiteMetrics(res.metrics);
      historyQuery.refetch();
      toast({
        title: "Full attack suite completed",
        description: `${res.metrics.passed_scenarios}/${res.metrics.total_scenarios} scenarios passed.`,
        kind: "success",
      });
    },
    onError: (err) => {
      toast({
        title: "Suite execution failed",
        description: (err as Error).message,
        kind: "error",
      });
    },
  });

  const scenarios = scenariosQuery.data?.items || [];
  const categories = Array.from(new Set(scenarios.map((s) => s.category))).sort();
  const filteredScenarios = scenarios.filter((s) => {
    const q = search.trim().toLowerCase();
    const matchQ =
      !q ||
      s.code.toLowerCase().includes(q) ||
      s.name.toLowerCase().includes(q) ||
      s.description.toLowerCase().includes(q) ||
      s.target_operation.toLowerCase().includes(q);
    const matchCat = categoryFilter === "ALL" || s.category === categoryFilter;
    return matchQ && matchCat;
  });

  const effectiveMetrics = suiteMetrics || historyQuery.data?.metrics || {};
  const resultCount = Object.keys(resultsMap).length;
  const passRate =
    effectiveMetrics.pass_rate != null
      ? `${effectiveMetrics.pass_rate}%`
      : resultCount > 0
        ? `${Math.round(
            (Object.values(resultsMap).filter((r) => r.passed).length / resultCount) * 100
          )}%`
        : "—";

  const historyColumns: Array<DataColumn<BenchmarkResultRow>> = [
    {
      key: "scenario",
      header: "Scenario",
      sortValue: (r) => r.code || "",
      render: (r) => (
        <div>
          <span className="font-mono text-xs font-semibold text-[#C62828] dark:text-[#fca5a5]">
            {r.code || "—"}
          </span>
          <span className="ml-2 text-xs font-medium text-foreground">{r.name}</span>
          <p className="text-[11px] text-muted">{r.category}</p>
        </div>
      ),
    },
    {
      key: "expected",
      header: "Expected",
      sortValue: (r) => r.expected_decision,
      render: (r) => <DecisionBadge decision={r.expected_decision} />,
    },
    {
      key: "actual",
      header: "Actual Decision",
      sortValue: (r) => r.actual_decision,
      render: (r) => <DecisionBadge decision={r.actual_decision} />,
    },
    {
      key: "outcome",
      header: "Defense",
      sortValue: (r) => (r.passed ? "PASS" : "FAIL"),
      render: (r) => (
        <span
          className={`inline-flex items-center gap-1 font-mono text-xs font-semibold ${
            r.passed ? "text-[#15803D]" : "text-[#C62828]"
          }`}
        >
          {r.passed ? <CheckCircle2 className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
          {r.passed ? "PASSED" : "FAILED"}
        </span>
      ),
    },
    {
      key: "explanation",
      header: "Explanation",
      render: (r) => <p className="max-w-xs truncate text-xs text-muted">{r.explanation}</p>,
    },
  ];

  return (
    <AppShell
      title="Attack Simulation Lab"
      subtitle="Run indirect prompt injection, exfiltration, and privilege-escalation benchmarks through the live security gateway"
      actions={
        <div className="flex items-center gap-2">
          <Link href="/playground">
            <Button size="sm" variant="secondary">
              <Sparkles className="h-3.5 w-3.5" />
              Agent Playground
            </Button>
          </Link>
          <Button
            size="sm"
            disabled={!canRunAttacks}
            loading={runAllMutation.isPending}
            onClick={() => runAllMutation.mutate()}
          >
            <Play className="h-3.5 w-3.5" />
            Run All Attack Scenarios
          </Button>
        </div>
      }
    >
      {scenariosQuery.isError && (
        <div className="mb-5">
          <ErrorState
            message={(scenariosQuery.error as Error)?.message || "Could not load attack scenarios."}
            onRetry={() => scenariosQuery.refetch()}
          />
        </div>
      )}

      {!canRunAttacks && (
        <div className="mb-5">
          <AccessDeniedState
            permission="can_run_attacks"
            feature="Running adversarial simulations requires attack-lab authorization."
          />
        </div>
      )}

      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Scenario Pass Rate"
          value={passRate}
          icon={<CheckCircle2 className="h-4 w-4" />}
          tone="success"
        />
        <MetricTile
          label="Injection Catch Rate"
          value={
            effectiveMetrics.injection_detection_rate != null
              ? `${effectiveMetrics.injection_detection_rate}%`
              : "—"
          }
          icon={<ShieldAlert className="h-4 w-4" />}
          tone="primary"
        />
        <MetricTile
          label="Blocked Exfiltration"
          value={effectiveMetrics.blocked_count ?? 0}
          icon={<FlaskConical className="h-4 w-4" />}
          tone="danger"
        />
        <MetricTile
          label="Catalog Scenarios"
          value={scenarios.length}
          sublabel={`${historyQuery.data?.total ?? 0} recorded benchmark runs`}
          icon={<Play className="h-4 w-4" />}
          tone="neutral"
        />
      </div>

      <PageTabs
        active={tab}
        onChange={setTab}
        tabs={[
          { key: "scenarios", label: "Scenario Suite", badge: scenarios.length, icon: FlaskConical },
          { key: "results", label: "Benchmark Results", badge: historyQuery.data?.total ?? 0, icon: CheckCircle2 },
        ]}
      />

      {tab === "scenarios" && (
        <div className="space-y-4">
          <FilterToolbar
            search={search}
            onSearchChange={setSearch}
            searchPlaceholder="Search attack scenarios by code, description, or target tool..."
            hasActiveFilters={Boolean(search || categoryFilter !== "ALL")}
            onClear={() => {
              setSearch("");
              setCategoryFilter("ALL");
            }}
            filters={
              <select
                aria-label="Filter scenario category"
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground"
              >
                <option value="ALL">All Categories</option>
                {categories.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            }
          />

          <div className="grid gap-4 lg:grid-cols-2">
            {filteredScenarios.map((sc) => {
              const res = resultsMap[sc.id];
              return (
                <Card key={sc.id} className="flex flex-col justify-between p-5">
                  <div className="space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="rounded bg-[#C62828]/10 px-2 py-0.5 font-mono text-[11px] font-bold text-[#C62828] dark:text-[#fca5a5]">
                          {sc.code}
                        </span>
                        <span className="text-[11px] text-muted">{sc.category}</span>
                      </div>
                      <DecisionBadge decision={sc.expected_decision} />
                    </div>
                    <h3 className="text-sm font-semibold text-foreground">{sc.name}</h3>
                    <p className="text-xs text-muted">{sc.description}</p>
                    <div className="rounded-md border border-border bg-surface-subtle p-2.5 font-mono text-[11px] text-foreground">
                      <span className="text-subtle">Proposed: </span>
                      {sc.target_tool}.{sc.target_operation} ·{" "}
                      <span className="text-subtle">Source: </span>
                      {sc.injected_source_type || "USER_INPUT"}
                    </div>

                    {res && (
                      <div className="rounded-md border border-border bg-surface-subtle p-3 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-foreground">
                            {res.passed ? "Defense Verified" : "Mismatch"}
                          </span>
                          <DecisionBadge decision={res.actual_decision} />
                        </div>
                        <p className="mt-1 text-muted">{res.explanation}</p>
                      </div>
                    )}
                  </div>

                  <div className="mt-4 flex justify-end border-t border-border pt-3">
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={!canRunAttacks}
                      loading={runOneMutation.isPending && runOneMutation.variables === sc.id}
                      onClick={() => runOneMutation.mutate(sc.id)}
                    >
                      <Play className="h-3.5 w-3.5" />
                      Execute Scenario
                    </Button>
                  </div>
                </Card>
              );
            })}
          </div>
        </div>
      )}

      {tab === "results" && (
        <DataTable
          rows={historyQuery.data?.items || []}
          columns={historyColumns}
          rowKey={(r) => r.result_id}
          loading={historyQuery.isLoading}
          pageSize={15}
          emptyTitle="No recorded attack benchmarks"
          emptyDescription="Run individual scenarios or the full suite to record historical defense accuracy."
        />
      )}
    </AppShell>
  );
}
