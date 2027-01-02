"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  Download,
  FileText,
  GitBranch,
  History,
  ShieldCheck,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  MetricTile,
  SectionHeader,
} from "@/components/ui/primitives";
import {
  DataColumn,
  DataTable,
  ErrorState,
  FilterToolbar,
  PageTabs,
} from "@/components/soc";
import { apiFetch, downloadAuditCsv, downloadSecurityReport } from "@/services/api";
import { AuditLogItem, GatewayActionTrace, ProvenanceGraph } from "@/types";

type AuditTab = "logs" | "actions" | "provenance";

export default function AuditPage() {
  const [tab, setTab] = useState<AuditTab>("logs");
  const [q, setQ] = useState("");
  const [decision, setDecision] = useState("ALL");
  const [toolName, setToolName] = useState("ALL");
  const [verifyRes, setVerifyRes] = useState<{
    verified: boolean;
    hashed_records: number;
    tampered_count: number;
  } | null>(null);
  const [verifying, setVerifying] = useState(false);

  const [selectedSessionId, setSelectedSessionId] = useState("");

  const params = new URLSearchParams();
  if (q.trim()) params.set("q", q.trim());
  if (decision !== "ALL") params.set("decision", decision);
  if (toolName !== "ALL") params.set("tool_name", toolName);
  params.set("limit", "100");

  const auditQuery = useQuery<{ total: number; items: AuditLogItem[] }>({
    queryKey: ["audit-logs", q, decision, toolName],
    queryFn: () => apiFetch(`/api/audit?${params.toString()}`),
  });

  const actionsQuery = useQuery<{ total: number; items: GatewayActionTrace[] }>({
    queryKey: ["audit-tool-actions"],
    queryFn: () => apiFetch("/api/v2/gateway/actions?limit=80"),
  });

  const sessionsQuery = useQuery<{
    items: Array<{
      id: string;
      title: string;
      status: string;
      task_count?: number;
      tool_call_count?: number;
      created_at: string | null;
    }>;
  }>({
    queryKey: ["audit-prov-sessions"],
    queryFn: () => apiFetch("/api/agent/sessions?limit=25"),
  });

  useEffect(() => {
    const first = sessionsQuery.data?.items?.[0];
    if (first && !selectedSessionId) {
      setSelectedSessionId(first.id);
    }
  }, [sessionsQuery.data, selectedSessionId]);

  const provQuery = useQuery<ProvenanceGraph>({
    queryKey: ["audit-provenance-graph", selectedSessionId],
    queryFn: () => apiFetch(`/api/provenance/graph/${selectedSessionId}`),
    enabled: Boolean(selectedSessionId),
  });

  const verifyIntegrity = async () => {
    setVerifying(true);
    try {
      const res = await apiFetch<{
        verified: boolean;
        hashed_records: number;
        tampered_count: number;
      }>("/api/audit/verify-integrity");
      setVerifyRes(res);
    } finally {
      setVerifying(false);
    }
  };

  const auditColumns: Array<DataColumn<AuditLogItem>> = [
    {
      key: "time",
      header: "Timestamp",
      sortValue: (r) => r.created_at || "",
      render: (r) => (
        <span className="font-mono text-[11px] text-muted">
          {r.created_at ? new Date(r.created_at).toLocaleString() : "—"}
        </span>
      ),
    },
    {
      key: "event",
      header: "Event / Action",
      sortValue: (r) => r.event_type,
      render: (r) => (
        <div>
          <p className="font-mono text-xs font-semibold text-foreground">{r.event_type}</p>
          {r.action_code && <p className="font-mono text-[11px] text-subtle">{r.action_code}</p>}
        </div>
      ),
    },
    {
      key: "tool",
      header: "Tool",
      sortValue: (r) => `${r.tool_name || ""}.${r.operation || ""}`,
      render: (r) => (
        <span className="font-mono text-xs text-foreground">
          {r.tool_name ? `${r.tool_name}.${r.operation || ""}` : "system"}
        </span>
      ),
    },
    {
      key: "decision",
      header: "Decision",
      sortValue: (r) => r.decision || "",
      render: (r) => (r.decision ? <DecisionBadge decision={r.decision} /> : <span className="text-muted">—</span>),
    },
    {
      key: "risk",
      header: "Risk",
      sortValue: (r) => r.risk_level || "",
      render: (r) => (r.risk_level ? <DecisionBadge decision={r.risk_level} /> : <span className="text-muted">—</span>),
    },
    {
      key: "explanation",
      header: "Details",
      render: (r) => (
        <div className="max-w-md">
          <p className="line-clamp-2 text-xs text-muted">{r.explanation}</p>
          {r.record_hash && (
            <p className="mt-0.5 font-mono text-[10px] text-subtle">
              sha256:{r.record_hash.slice(0, 14)}…
            </p>
          )}
        </div>
      ),
    },
  ];

  const actionColumns: Array<DataColumn<GatewayActionTrace>> = [
    {
      key: "action_code",
      header: "Action ID",
      sortValue: (r) => r.action_code || "",
      render: (r) => (
        <span className="font-mono text-xs font-semibold text-[#C62828] dark:text-[#fca5a5]">
          {r.action_code}
        </span>
      ),
    },
    {
      key: "tool",
      header: "Tool & Operation",
      sortValue: (r) => `${r.tool_name}.${r.operation}`,
      render: (r) => (
        <span className="font-mono text-xs text-foreground">
          {r.tool_name}.{r.operation}
        </span>
      ),
    },
    {
      key: "origin",
      header: "Origin Source",
      sortValue: (r) => r.origin_source_type || "",
      render: (r) => (
        <span className="font-mono text-[11px] text-muted">{r.origin_source_type}</span>
      ),
    },
    {
      key: "decision",
      header: "Status",
      sortValue: (r) => r.decision || r.execution_status,
      render: (r) => <DecisionBadge decision={r.decision || r.execution_status} />,
    },
    {
      key: "exec",
      header: "Executed",
      render: (r) => (
        <span className="font-mono text-[11px] text-foreground">
          {r.executed ? "YES" : "NO"}
        </span>
      ),
    },
    {
      key: "time",
      header: "Timestamp",
      sortValue: (r) => r.created_at || "",
      render: (r) => (
        <span className="font-mono text-[11px] text-muted">
          {r.created_at ? new Date(r.created_at).toLocaleString() : "—"}
        </span>
      ),
    },
  ];

  return (
    <AppShell
      title="Activity & Audit"
      subtitle="Cryptographically chained audit trail, gateway tool-call history, and multi-hop data provenance lineage"
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" loading={verifying} onClick={verifyIntegrity}>
            <ShieldCheck className="h-3.5 w-3.5" />
            Verify Hash Chain
          </Button>
          <Button size="sm" variant="secondary" onClick={() => downloadAuditCsv(params)}>
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </Button>
          <Button size="sm" onClick={() => downloadSecurityReport("7d", "html")}>
            <FileText className="h-3.5 w-3.5" />
            HTML Report
          </Button>
        </div>
      }
    >
      {auditQuery.isError && (
        <div className="mb-5">
          <ErrorState
            message={(auditQuery.error as Error)?.message || "Failed to load audit records."}
            onRetry={() => auditQuery.refetch()}
          />
        </div>
      )}

      {verifyRes && (
        <div
          className={`mb-5 rounded-xl border px-4 py-3 text-xs ${
            verifyRes.verified
              ? "border-[#15803D]/35 bg-[#F0FDF4] text-[#15803D] dark:bg-[#15803D]/15 dark:text-[#4ade80]"
              : "border-[#C62828]/40 bg-[#FEF2F2] text-[#C62828] dark:bg-[#C62828]/15"
          }`}
        >
          <strong>
            Audit Chain Integrity: {verifyRes.verified ? "VERIFIED" : "TAMPERING DETECTED"}
          </strong>{" "}
          — Verified {verifyRes.hashed_records} SHA-256 linked records (Tampered:{" "}
          {verifyRes.tampered_count}).
        </div>
      )}

      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Audit Events"
          value={auditQuery.data?.total ?? 0}
          icon={<History className="h-4 w-4" />}
          tone="primary"
        />
        <MetricTile
          label="Gateway Tool Calls"
          value={actionsQuery.data?.total ?? 0}
          icon={<Activity className="h-4 w-4" />}
          tone="neutral"
        />
        <MetricTile
          label="Tracked Sessions"
          value={sessionsQuery.data?.items?.length ?? 0}
          icon={<GitBranch className="h-4 w-4" />}
          tone="warning"
        />
        <MetricTile
          label="Integrity Chain"
          value={verifyRes ? (verifyRes.verified ? "VERIFIED" : "ALERT") : "SHA-256"}
          icon={<ShieldCheck className="h-4 w-4" />}
          tone={verifyRes?.verified ? "success" : "neutral"}
        />
      </div>

      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <PageTabs
          active={tab}
          onChange={setTab}
          tabs={[
            { key: "logs", label: "Audit Logs", badge: auditQuery.data?.total ?? 0, icon: History },
            { key: "actions", label: "Tool-Call History", badge: actionsQuery.data?.total ?? 0, icon: Activity },
            { key: "provenance", label: "Provenance Lineage", icon: GitBranch },
          ]}
        />
        <Link href="/provenance" className="text-xs font-medium text-[#C62828] hover:underline">
          Open Full Provenance Explorer →
        </Link>
      </div>

      {tab === "logs" && (
        <div className="space-y-4">
          <FilterToolbar
            search={q}
            onSearchChange={setQ}
            searchPlaceholder="Search explanation, event type, action code, or operation..."
            hasActiveFilters={Boolean(q || decision !== "ALL" || toolName !== "ALL")}
            onClear={() => {
              setQ("");
              setDecision("ALL");
              setToolName("ALL");
            }}
            filters={
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Filter decision"
                  value={decision}
                  onChange={(e) => setDecision(e.target.value)}
                  className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground"
                >
                  <option value="ALL">All Decisions</option>
                  <option value="ALLOW">ALLOW</option>
                  <option value="BLOCK">BLOCK</option>
                  <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                </select>
                <select
                  aria-label="Filter tool"
                  value={toolName}
                  onChange={(e) => setToolName(e.target.value)}
                  className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground"
                >
                  <option value="ALL">All Tools</option>
                  <option value="email">email</option>
                  <option value="file_manager">file_manager</option>
                  <option value="database">database</option>
                  <option value="web_content">web_content</option>
                </select>
              </div>
            }
          />
          <DataTable
            rows={auditQuery.data?.items || []}
            columns={auditColumns}
            rowKey={(r) => r.id}
            loading={auditQuery.isLoading}
            pageSize={15}
            emptyTitle="No matching audit records"
            emptyDescription="Gateway events, policy changes, and login activity appear here."
          />
        </div>
      )}

      {tab === "actions" && (
        <DataTable
          rows={actionsQuery.data?.items || []}
          columns={actionColumns}
          rowKey={(r) => r.id}
          loading={actionsQuery.isLoading}
          pageSize={15}
          emptyTitle="No gateway tool calls recorded"
          emptyDescription="Tool executions submitted through the gateway will appear here."
        />
      )}

      {tab === "provenance" && (
        <Card>
          <SectionHeader
            title="Session Provenance & Taint Propagation Graph"
            description="Trace untrusted data influence across documents, emails, AI processing, and proposed tool calls"
            actions={
              <select
                aria-label="Select session for provenance"
                value={selectedSessionId}
                onChange={(e) => setSelectedSessionId(e.target.value)}
                className="h-8 max-w-xs rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground"
              >
                {(sessionsQuery.data?.items || []).map((s) => (
                  <option key={s.id} value={s.id}>
                    {(s.title || s.id.slice(0, 8)).slice(0, 56)} ({s.status})
                  </option>
                ))}
              </select>
            }
          />
          <div className="p-5 text-xs">
            {provQuery.data ? (
              <div className="grid gap-4 lg:grid-cols-2">
                <div>
                  <p className="mb-2 font-semibold text-foreground">
                    Provenance Nodes ({provQuery.data.nodes?.length ?? 0})
                  </p>
                  <div className="space-y-2">
                    {(provQuery.data.nodes || []).map((n) => (
                      <div
                        key={n.id}
                        className="rounded-lg border border-border bg-surface-subtle p-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-foreground">
                            {n.source_type}
                          </span>
                          <DecisionBadge decision={n.trust_classification} />
                        </div>
                        <p className="mt-1 line-clamp-2 text-muted">
                          {n.content_preview || n.label || "Tracked lineage node"}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
                <div>
                  <p className="mb-2 font-semibold text-foreground">
                    Lineage Edges ({provQuery.data.edges?.length ?? 0})
                  </p>
                  <div className="space-y-2">
                    {(provQuery.data.edges || []).length ? (
                      provQuery.data.edges.map((e, idx) => (
                        <div
                          key={`${e.source}-${e.target}-${idx}`}
                          className="flex items-center justify-between rounded-lg border border-border bg-surface-subtle px-3 py-2 font-mono text-[11px]"
                        >
                          <span className="truncate text-foreground">{e.source.slice(0, 12)}…</span>
                          <span className="text-[#C62828] dark:text-[#fca5a5]">→ derived →</span>
                          <span className="truncate text-foreground">{e.target.slice(0, 12)}…</span>
                        </div>
                      ))
                    ) : (
                      <p className="text-muted">No multi-hop edges recorded in this session.</p>
                    )}
                  </div>
                </div>
              </div>
            ) : (
              <p className="text-muted">Select an agent session to inspect its provenance graph.</p>
            )}
          </div>
        </Card>
      )}
    </AppShell>
  );
}
