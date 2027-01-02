"use client";

import React, { Suspense, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  ChevronDown,
  ChevronRight,
  GitBranch,
  Search,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Card,
  DecisionBadge,
  EmptyState,
  RedactedText,
  SectionHeader,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { GatewayActionTrace } from "@/types";

function TraceTimelineStep({
  stepNumber,
  label,
  status,
  summary,
  instrumented = true,
  details,
}: {
  stepNumber: number;
  label: string;
  status: string;
  summary: string;
  instrumented?: boolean;
  details?: unknown;
}) {
  const [open, setOpen] = useState(false);

  return (
    <div className="border-b border-border last:border-b-0">
      <button
        type="button"
        onClick={() => details !== undefined && setOpen((o) => !o)}
        className="flex w-full items-start justify-between gap-3 px-4 py-3 text-left hover:bg-surface-hover"
      >
        <div className="flex min-w-0 items-start gap-3">
          <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-border bg-surface-subtle font-mono text-[10px] font-semibold text-muted">
            {stepNumber}
          </span>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-foreground">{label}</span>
              <span
                className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                  instrumented
                    ? "bg-surface-subtle text-muted"
                    : "border border-border text-subtle italic"
                }`}
              >
                {status}
              </span>
            </div>
            <p className="mt-1 text-xs text-muted">
              <RedactedText text={summary} />
            </p>
          </div>
        </div>
        {details !== undefined && (
          <span className="mt-1 text-subtle">
            {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
          </span>
        )}
      </button>
      {open && details !== undefined && (
        <div className="border-t border-border bg-canvas px-4 py-3 pl-12">
          <pre className="overflow-x-auto font-mono text-[11px] text-foreground">
            {JSON.stringify(details, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}

function TracesContent() {
  const searchParams = useSearchParams();
  const initialAction = searchParams.get("action") || "";
  const [search, setSearch] = useState(initialAction);
  const [decisionFilter, setDecisionFilter] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const actionsQuery = useQuery<{ items: GatewayActionTrace[] }>({
    queryKey: ["execution-traces", decisionFilter],
    queryFn: () =>
      apiFetch(
        `/api/v2/gateway/actions?limit=100${decisionFilter ? `&decision=${decisionFilter}` : ""}`
      ),
    refetchInterval: 10000,
  });

  const filtered = useMemo(() => {
    const rows = actionsQuery.data?.items || [];
    if (!search.trim()) return rows;
    const q = search.toLowerCase();
    return rows.filter(
      (r) =>
        r.action_code.toLowerCase().includes(q) ||
        r.agent_name.toLowerCase().includes(q) ||
        `${r.tool_name}.${r.operation}`.toLowerCase().includes(q) ||
        (r.user_prompt || "").toLowerCase().includes(q)
    );
  }, [actionsQuery.data, search]);

  useEffect(() => {
    if (initialAction && filtered.length) {
      const exact = filtered.find((f) => f.action_code === initialAction);
      if (exact) setSelectedId(exact.id);
    } else if (!selectedId && filtered.length) {
      setSelectedId(filtered[0].id);
    }
  }, [initialAction, filtered, selectedId]);

  const active = filtered.find((f) => f.id === selectedId) || filtered[0];

  const checkDetails = (active?.check_details || {}) as Record<string, unknown>;

  return (
    <AppShell
      title="Execution Traces"
      subtitle="End-to-end chronological timeline from user request through gateway interception, security checks, approval, and execution"
    >
      <div className="grid gap-5 lg:grid-cols-12">
        {/* Left Trace List */}
        <Card className="lg:col-span-5">
          <div className="border-b border-border p-3.5 space-y-2.5">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-subtle" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search action code, agent, tool..."
                className="h-9 w-full rounded-md border border-border bg-surface-subtle pl-8 pr-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {["", "ALLOW", "BLOCK", "REQUIRE_APPROVAL"].map((d) => (
                <button
                  key={d || "ALL"}
                  type="button"
                  onClick={() => setDecisionFilter(d)}
                  className={`h-7 rounded-md border px-2.5 text-[11px] font-medium transition-colors ${
                    decisionFilter === d
                      ? "border-[#C62828]/40 bg-[#C62828]/10 text-[#C62828] dark:text-[#fca5a5]"
                      : "border-border bg-surface-subtle text-muted hover:text-foreground"
                  }`}
                >
                  {d || "All"}
                </button>
              ))}
            </div>
          </div>

          <div className="max-h-[680px] divide-y divide-border overflow-y-auto">
            {filtered.length ? (
              filtered.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSelectedId(item.id)}
                  className={`w-full px-4 py-3 text-left transition-colors ${
                    active?.id === item.id
                      ? "bg-[#C62828]/8 shadow-[inset_2px_0_0_0_#C62828]"
                      : "hover:bg-surface-hover"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-[#C62828] dark:text-[#f87171]">
                        {item.action_code}
                      </span>
                      <span className="font-mono text-xs text-foreground">
                        {item.tool_name}.{item.operation}
                      </span>
                    </div>
                    <DecisionBadge decision={item.decision} />
                  </div>
                  <div className="mt-1 flex items-center justify-between text-[11px] text-muted">
                    <span className="truncate">{item.agent_name}</span>
                    <span className="tabular-nums font-mono">{item.latency_ms} ms</span>
                  </div>
                </button>
              ))
            ) : (
              <EmptyState
                icon={<Activity className="h-5 w-5" />}
                title="No execution traces"
                description="Execute a tool call via Playground, Attack Lab, or an external SDK agent."
              />
            )}
          </div>
        </Card>

        {/* Right Trace Timeline */}
        <Card className="lg:col-span-7">
          {active ? (
            <>
              <SectionHeader
                title={`Trace ${active.action_code} · ${active.tool_name}.${active.operation}`}
                description={`Agent: ${active.agent_name} (${active.agent_code || "INTERNAL"}) · Origin: ${active.origin_source_type}`}
                actions={
                  <div className="flex items-center gap-2">
                    <DecisionBadge decision={active.decision} />
                    <Link
                      href={`/provenance?session=${active.session_id}`}
                      className="inline-flex items-center gap-1 rounded-md border border-border bg-surface-subtle px-2.5 py-1 text-[11px] font-medium text-foreground hover:bg-surface-hover"
                    >
                      <GitBranch className="h-3 w-3 text-[#C62828]" />
                      Provenance
                    </Link>
                  </div>
                }
              />

              <div>
                <TraceTimelineStep
                  stepNumber={1}
                  label="User Request"
                  status={active.user_prompt ? "RECORDED" : "NOT INSTRUMENTED"}
                  instrumented={Boolean(active.user_prompt)}
                  summary={
                    active.user_prompt ||
                    "Not instrumented — caller did not attach a user prompt."
                  }
                />
                <TraceTimelineStep
                  stepNumber={2}
                  label="Model Request Metadata"
                  status={active.session_status ? "RECORDED" : "NOT INSTRUMENTED"}
                  instrumented={Boolean(active.session_status)}
                  summary={`Session mode: ${active.session_status || "Unknown"} · Origin source: ${active.origin_source_type}`}
                  details={{
                    session_id: active.session_id,
                    agent_name: active.agent_name,
                    agent_code: active.agent_code,
                    note:
                      active.agent_code === "INTERNAL"
                        ? "Orchestrated via internal LangGraph StateGraph"
                        : "External model reasoning executed outside AgentShield; only gateway-routed metadata recorded",
                  }}
                />
                <TraceTimelineStep
                  stepNumber={3}
                  label="Proposed Tool Action"
                  status="INTERCEPTED"
                  summary={`${active.tool_name}.${active.operation} · Payload SHA-256: ${(active.payload_hash || "").slice(0, 16)}…`}
                  details={{
                    tool_name: active.tool_name,
                    operation: active.operation,
                    arguments: active.arguments,
                    payload_hash: active.payload_hash,
                  }}
                />
                <TraceTimelineStep
                  stepNumber={4}
                  label="Gateway Authentication & Validation"
                  status={active.tool_schema_validated ? "VERIFIED" : "SCHEMA_FAILED"}
                  summary={`Schema validated: ${String(active.tool_schema_validated ?? true)}${active.request_id ? ` · Replay nonce: ${active.request_id}` : ""}`}
                  details={{
                    external_agent_id: active.agent_id,
                    request_id: active.request_id || "Internal session (no external nonce)",
                    tool_schema_validated: active.tool_schema_validated,
                  }}
                />
                <TraceTimelineStep
                  stepNumber={5}
                  label="Security Analysis"
                  status={`RISK: ${active.risk_level || "LOW"}`}
                  summary={`Risk score ${active.risk_score ?? 0} across Intent, Injection, Provenance, and Sensitive Data analyzers`}
                  details={checkDetails}
                />
                <TraceTimelineStep
                  stepNumber={6}
                  label="Security Decision"
                  status={active.decision || "PENDING"}
                  summary={active.reason || "No decision explanation recorded."}
                />
                <TraceTimelineStep
                  stepNumber={7}
                  label="Human Approval"
                  status={active.approval ? active.approval.status : "NOT REQUIRED"}
                  instrumented={Boolean(active.approval)}
                  summary={
                    active.approval
                      ? `Approval ${active.approval.id.slice(0, 8)}… (${active.approval.status}) under Policy v${active.approval.policy_version}`
                      : "Human approval was not required for this decision."
                  }
                  details={active.approval || undefined}
                />
                <TraceTimelineStep
                  stepNumber={8}
                  label="Tool Execution"
                  status={active.execution_status}
                  summary={`Executed: ${active.executed ? "YES (Controlled Adapter)" : "NO"} · Gateway latency: ${active.latency_ms} ms`}
                />
                <TraceTimelineStep
                  stepNumber={9}
                  label="Tool Result"
                  status={active.execution_result ? "RECORDED" : "NONE"}
                  instrumented={Boolean(active.execution_result)}
                  summary={
                    active.executed
                      ? "Tool adapter returned simulated execution output."
                      : "Execution blocked or awaiting approval; no tool output produced."
                  }
                  details={active.execution_result || undefined}
                />
                <TraceTimelineStep
                  stepNumber={10}
                  label="Final Response"
                  status={active.final_response ? "RECORDED" : "NOT INSTRUMENTED"}
                  instrumented={Boolean(active.final_response)}
                  summary={
                    active.final_response
                      ? active.final_response.slice(0, 220)
                      : "Not instrumented — external caller constructs final user response after receiving gateway decision."
                  }
                  details={
                    active.final_response
                      ? { final_response: active.final_response }
                      : undefined
                  }
                />
              </div>
            </>
          ) : (
            <EmptyState
              icon={<Activity className="h-5 w-5" />}
              title="Select a trace to inspect"
              description="Choose any intercepted tool action on the left to inspect its 10-stage timeline."
            />
          )}
        </Card>
      </div>
    </AppShell>
  );
}

export default function ExecutionTracesPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-canvas" />}>
      <TracesContent />
    </Suspense>
  );
}
