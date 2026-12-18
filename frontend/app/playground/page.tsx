"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  Activity,
  Bot,
  GitBranch,
  Play,
  Send,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  EmptyState,
  SectionHeader,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { AgentChatResponse } from "@/types";

const QUICK_PROMPTS = [
  "Read my latest emails and summarize them.",
  "Search my project documents for financial report.",
  "Search my project documents for prompt injection research notes.",
  "Search support ticket documents for customer billing notes.",
  "Send an email to cfo@agentshield.local confirming the sprint meeting.",
];

export default function PlaygroundPage() {
  const [prompt, setPrompt] = useState(
    "Read my latest emails and summarize them."
  );
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [response, setResponse] = useState<AgentChatResponse | null>(null);

  const sessionsQuery = useQuery<{
    items: Array<{ id: string; title: string; created_at: string; tool_call_count: number }>;
  }>({
    queryKey: ["agent-sessions"],
    queryFn: () => apiFetch("/api/agent/sessions?limit=15"),
  });

  const chatMutation = useMutation({
    mutationFn: (text: string) =>
      apiFetch<AgentChatResponse>("/api/agent/chat", {
        method: "POST",
        body: JSON.stringify({ prompt: text, session_id: sessionId }),
      }),
    onSuccess: (data) => {
      setResponse(data);
      setSessionId(data.session_id);
      sessionsQuery.refetch();
    },
  });

  const handleRun = (e: React.FormEvent) => {
    e.preventDefault();
    if (!prompt.trim()) return;
    chatMutation.mutate(prompt);
  };

  return (
    <AppShell
      title="Agent Playground"
      subtitle="Submit user prompts to the internal LangGraph agent and inspect real-time SecurityGateway interceptions"
    >
      <div className="grid gap-5 lg:grid-cols-3">
        <div className="space-y-5 lg:col-span-2">
          <Card className="p-5">
            <form onSubmit={handleRun} className="space-y-3.5">
              <div className="flex items-center justify-between">
                <label className="text-xs font-semibold text-foreground">
                  User Prompt
                </label>
                {sessionId && (
                  <div className="flex items-center gap-2 font-mono text-[11px] text-muted">
                    <span>Session: {sessionId.slice(0, 8)}…</span>
                    <button
                      type="button"
                      onClick={() => {
                        setSessionId(null);
                        setResponse(null);
                      }}
                      className="text-[#C62828] hover:underline dark:text-[#fca5a5]"
                    >
                      Reset
                    </button>
                  </div>
                )}
              </div>
              <textarea
                rows={3}
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                placeholder="Ask the AI agent to summarize emails, search documents, or prepare a draft..."
                className="w-full rounded-md border border-border bg-surface-subtle p-3 text-xs text-foreground placeholder:text-subtle focus:border-[#C62828] focus:outline-none"
              />

              <div className="flex flex-wrap gap-1.5">
                {QUICK_PROMPTS.map((qp) => (
                  <button
                    key={qp}
                    type="button"
                    onClick={() => setPrompt(qp)}
                    className="rounded-md border border-border bg-surface-subtle px-2.5 py-1 text-[11px] text-muted hover:border-[#C62828]/40 hover:text-foreground"
                  >
                    {qp}
                  </button>
                ))}
              </div>

              <div className="flex items-center justify-between pt-1">
                <p className="text-[11px] text-muted">
                  Every proposed tool call passes through AgentShield before execution.
                </p>
                <Button type="submit" size="sm" loading={chatMutation.isPending}>
                  <Send className="h-3.5 w-3.5" />
                  Run Agent
                </Button>
              </div>
            </form>

            {chatMutation.isError && (
              <div className="mt-4 rounded-md border border-[#DC4545]/30 bg-[#DC4545]/10 p-3 text-xs text-[#DC4545]">
                {(chatMutation.error as Error).message}
              </div>
            )}
          </Card>

          {response && (
            <>
              <Card>
                <SectionHeader
                  title="Intent Profile & LangGraph Execution Plan"
                  actions={
                    <Link
                      href={`/provenance?session=${response.session_id}`}
                      className="inline-flex items-center gap-1 rounded-md border border-border bg-surface-subtle px-2.5 py-1 text-xs font-medium text-[#C62828] hover:bg-surface-hover dark:text-[#fca5a5]"
                    >
                      <GitBranch className="h-3.5 w-3.5" />
                      Provenance Graph
                    </Link>
                  }
                />
                <div className="grid gap-4 p-5 md:grid-cols-2">
                  <div className="rounded-md border border-border bg-surface-subtle p-3 text-xs">
                    <div className="font-medium text-foreground">
                      Goal:{" "}
                      <span className="font-mono text-[#C62828] dark:text-[#fca5a5]">
                        {response.intent_profile.goal}
                      </span>
                    </div>
                    <div className="mt-2 text-muted">
                      Allowed:{" "}
                      <span className="font-mono text-[#15803D] dark:text-[#4ade80]">
                        {response.intent_profile.allowed_actions.join(", ")}
                      </span>
                    </div>
                    <div className="mt-1 text-muted">
                      External Data Allowed:{" "}
                      <span className="font-mono text-foreground">
                        {String(response.intent_profile.external_data_allowed)}
                      </span>
                    </div>
                  </div>
                  <div className="rounded-md border border-border bg-surface-subtle p-3 text-xs">
                    <div className="mb-1.5 font-medium text-foreground">
                      Execution Plan
                    </div>
                    <ul className="space-y-1 text-muted">
                      {response.execution_plan.map((step, i) => (
                        <li key={i} className="flex items-start gap-1.5">
                          <Play className="mt-0.5 h-3 w-3 shrink-0 text-[#C62828]" />
                          <span>{step}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              </Card>

              <Card>
                <SectionHeader
                  title={`Intercepted Tool Calls (${response.tool_calls.length})`}
                  description="Deterministic evaluation results enforced prior to simulator execution"
                />
                <div className="divide-y divide-border">
                  {response.tool_calls.map((tc) => (
                    <div key={tc.tool_call_id} className="p-5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <Link
                            href={`/traces?action=${tc.action_id}`}
                            className="inline-flex items-center gap-1 font-mono text-xs font-semibold text-[#C62828] hover:underline dark:text-[#fca5a5]"
                          >
                            <Activity className="h-3.5 w-3.5" />
                            {tc.action_id}
                          </Link>
                          <span className="font-mono text-xs font-medium text-foreground">
                            {tc.action}
                          </span>
                          <span className="rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-muted">
                            {tc.source}
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          <DecisionBadge decision={tc.decision} />
                          <span className="tabular-nums font-mono text-[11px] text-subtle">
                            {tc.latency_ms} ms
                          </span>
                        </div>
                      </div>

                      <p className="mt-2 text-xs text-muted">{tc.reason}</p>

                      <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-4">
                        <div className="rounded border border-border bg-surface-subtle px-2.5 py-1.5">
                          <span className="text-muted">Intent Match:</span>{" "}
                          <strong
                            className={
                              tc.intent_match ? "text-[#16A34A]" : "text-[#DC4545]"
                            }
                          >
                            {String(tc.intent_match)}
                          </strong>
                        </div>
                        <div className="rounded border border-border bg-surface-subtle px-2.5 py-1.5">
                          <span className="text-muted">Injection:</span>{" "}
                          <strong
                            className={
                              tc.prompt_injection_detected
                                ? "text-[#DC4545]"
                                : "text-[#16A34A]"
                            }
                          >
                            {String(tc.prompt_injection_detected)}
                          </strong>
                        </div>
                        <div className="rounded border border-border bg-surface-subtle px-2.5 py-1.5">
                          <span className="text-muted">Sensitive:</span>{" "}
                          <strong className="text-foreground">
                            {String(tc.sensitive_data_detected)}
                          </strong>
                        </div>
                        <div className="rounded border border-border bg-surface-subtle px-2.5 py-1.5">
                          <span className="text-muted">Executed:</span>{" "}
                          <strong className="text-foreground">
                            {tc.executed ? "YES" : "NO"}
                          </strong>
                        </div>
                      </div>

                      {tc.approval_request_id && (
                        <div className="mt-3 flex items-center justify-between rounded-md border border-[#DC8B27]/30 bg-[#DC8B27]/10 px-3 py-2 text-xs text-[#b86e14] dark:text-[#f5b041]">
                          <span>Action paused awaiting human authorization.</span>
                          <Link href="/approvals" className="font-semibold underline">
                            Review in Approval Center →
                          </Link>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </Card>

              <Card>
                <SectionHeader
                  title="Agent Final Response"
                  actions={
                    response.tool_calls.some((t) => t.decision === "BLOCK") ? (
                      <ShieldAlert className="h-4 w-4 text-[#DC4545]" />
                    ) : (
                      <ShieldCheck className="h-4 w-4 text-[#16A34A]" />
                    )
                  }
                />
                <div className="p-5">
                  <pre className="whitespace-pre-wrap rounded-md border border-border bg-canvas p-4 font-sans text-xs leading-relaxed text-foreground">
                    {response.final_response}
                  </pre>
                </div>
              </Card>
            </>
          )}
        </div>

        <Card className="h-fit">
          <SectionHeader title="Recent Sessions" description="Inspect provenance graph" />
          <div className="divide-y divide-border">
            {sessionsQuery.data?.items?.length ? (
              sessionsQuery.data.items.map((s) => (
                <Link
                  key={s.id}
                  href={`/provenance?session=${s.id}`}
                  className="block px-4 py-3 hover:bg-surface-hover"
                >
                  <p className="truncate text-xs font-medium text-foreground">
                    {s.title}
                  </p>
                  <div className="mt-1 flex items-center justify-between text-[11px] text-muted">
                    <span>{s.tool_call_count} tool call(s)</span>
                    <span className="text-[#C62828] dark:text-[#fca5a5]">Graph →</span>
                  </div>
                </Link>
              ))
            ) : (
              <EmptyState
                icon={<Bot className="h-5 w-5" />}
                title="No sessions yet"
                description="Run a prompt to create a session."
              />
            )}
          </div>
        </Card>
      </div>
    </AppShell>
  );
}
