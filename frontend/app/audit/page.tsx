"use client";

import React, { Suspense, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  ArrowUpDown,
  ChevronDown,
  ChevronRight,
  Download,
  FileSearch,
  Search,
  ShieldCheck,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  EmptyState,
  RedactedText,
} from "@/components/ui/primitives";
import { apiFetch, downloadAuditCsv, downloadSecurityReport } from "@/services/api";
import { AuditLogItem } from "@/types";

function AuditLogsContent() {
  const searchParams = useSearchParams();
  const [q, setQ] = useState("");
  const [decision, setDecision] = useState(searchParams.get("decision") || "");
  const [toolName, setToolName] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [page, setPage] = useState(0);
  const [sortField, setSortField] = useState<"created_at" | "decision" | "risk_level">("created_at");
  const [sortAsc, setSortAsc] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const pageSize = 20;

  const buildParams = (includePagination = false) => {
    const params = new URLSearchParams();
    if (q.trim()) params.set("q", q.trim());
    if (decision) params.set("decision", decision);
    if (toolName) params.set("tool_name", toolName);
    if (dateFrom) params.set("date_from", `${dateFrom}T00:00:00`);
    if (dateTo) params.set("date_to", `${dateTo}T23:59:59`);
    if (includePagination) {
      params.set("limit", String(pageSize));
      params.set("offset", String(page * pageSize));
    }
    return params;
  };

  const auditQuery = useQuery<{ total: number; items: AuditLogItem[] }>({
    queryKey: ["audit-logs", q, decision, toolName, dateFrom, dateTo, page],
    queryFn: () => apiFetch(`/api/audit?${buildParams(true).toString()}`),
  });

  const integrityMutation = useMutation({
    mutationFn: () =>
      apiFetch<{
        verified: boolean;
        total_records: number;
        hashed_records: number;
        tampered_count: number;
      }>("/api/audit/verify-integrity"),
  });

  const sortedItems = useMemo(() => {
    const rows = [...(auditQuery.data?.items || [])];
    rows.sort((a, b) => {
      const av = String(a[sortField] || "");
      const bv = String(b[sortField] || "");
      return sortAsc ? av.localeCompare(bv) : bv.localeCompare(av);
    });
    return rows;
  }, [auditQuery.data, sortField, sortAsc]);

  const toggleSort = (field: "created_at" | "decision" | "risk_level") => {
    if (sortField === field) {
      setSortAsc((s) => !s);
    } else {
      setSortField(field);
      setSortAsc(false);
    }
  };

  const total = auditQuery.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <AppShell
      title="Audit Logs"
      subtitle="Append-only security compliance history with search, date filters, redaction, and CSV export"
      actions={
        <div className="flex flex-wrap gap-2">
          <Button
            variant="secondary"
            size="sm"
            loading={integrityMutation.isPending}
            onClick={() => integrityMutation.mutate()}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            Verify Hash Chain
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => downloadSecurityReport("7d", "html")}
          >
            <Download className="h-3.5 w-3.5" />
            HTML Security Report
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => downloadAuditCsv(buildParams(false))}
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </Button>
        </div>
      }
    >
      <Card className="mb-5 p-3.5">
        {integrityMutation.data && (
          <div
            className={`mb-3 rounded-md border px-3 py-2 text-xs ${
              integrityMutation.data.verified
                ? "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#16A34A] dark:text-[#4ade80]"
                : "border-[#DC4545]/30 bg-[#DC4545]/10 text-[#DC4545]"
            }`}
          >
            Audit Chain Integrity:{" "}
            <strong>{integrityMutation.data.verified ? "VERIFIED" : "TAMPER DETECTED"}</strong>{" "}
            · {integrityMutation.data.hashed_records} hash-chained records checked ·{" "}
            {integrityMutation.data.tampered_count} mismatch(es)
          </div>
        )}
        <div className="grid gap-2.5 md:grid-cols-6">
          <div className="relative md:col-span-2">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-subtle" />
            <input
              type="search"
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                setPage(0);
              }}
              placeholder="Search action code, event, explanation..."
              className="h-9 w-full rounded-md border border-border bg-surface-subtle pl-8 pr-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
            />
          </div>

          <select
            value={decision}
            onChange={(e) => {
              setDecision(e.target.value);
              setPage(0);
            }}
            aria-label="Filter by decision"
            className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
          >
            <option value="">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="BLOCK">BLOCK</option>
            <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
          </select>

          <select
            value={toolName}
            onChange={(e) => {
              setToolName(e.target.value);
              setPage(0);
            }}
            aria-label="Filter by tool"
            className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
          >
            <option value="">All Tools</option>
            <option value="email">email</option>
            <option value="file_manager">file_manager</option>
            <option value="database">database</option>
            <option value="web_search">web_search</option>
            <option value="web_content">web_content</option>
          </select>

          <input
            type="date"
            value={dateFrom}
            onChange={(e) => {
              setDateFrom(e.target.value);
              setPage(0);
            }}
            aria-label="From date"
            className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
          />

          <input
            type="date"
            value={dateTo}
            onChange={(e) => {
              setDateTo(e.target.value);
              setPage(0);
            }}
            aria-label="To date"
            className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
          />
        </div>
      </Card>

      <Card className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-surface-subtle text-[11px] text-muted">
              <tr>
                <th className="w-8 px-3 py-2.5" />
                <th className="px-4 py-2.5 font-medium">
                  <button
                    type="button"
                    onClick={() => toggleSort("created_at")}
                    className="inline-flex items-center gap-1 hover:text-foreground"
                  >
                    Timestamp
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="px-4 py-2.5 font-medium">Action / Event</th>
                <th className="px-4 py-2.5 font-medium">Tool</th>
                <th className="px-4 py-2.5 font-medium">
                  <button
                    type="button"
                    onClick={() => toggleSort("decision")}
                    className="inline-flex items-center gap-1 hover:text-foreground"
                  >
                    Decision
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="px-4 py-2.5 font-medium">
                  <button
                    type="button"
                    onClick={() => toggleSort("risk_level")}
                    className="inline-flex items-center gap-1 hover:text-foreground"
                  >
                    Severity
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="px-4 py-2.5 font-medium">Explanation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {sortedItems.length ? (
                sortedItems.map((row) => {
                  const isOpen = expandedId === row.id;
                  return (
                    <React.Fragment key={row.id}>
                      <tr className="h-10 hover:bg-surface-hover">
                        <td className="px-3 py-2">
                          <button
                            type="button"
                            onClick={() => setExpandedId(isOpen ? null : row.id)}
                            aria-label="Toggle event details"
                            className="text-muted hover:text-foreground"
                          >
                            {isOpen ? (
                              <ChevronDown className="h-3.5 w-3.5" />
                            ) : (
                              <ChevronRight className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </td>
                        <td className="whitespace-nowrap px-4 py-2 font-mono text-[11px] text-muted">
                          {row.created_at
                            ? new Date(row.created_at).toLocaleString()
                            : "—"}
                        </td>
                        <td className="px-4 py-2 font-mono text-[11px] text-foreground">
                          {row.action_code || row.event_type}
                        </td>
                        <td className="px-4 py-2 font-mono text-[11px] text-muted">
                          {row.tool_name
                            ? `${row.tool_name}.${row.operation}`
                            : "system"}
                        </td>
                        <td className="px-4 py-2">
                          <DecisionBadge decision={row.decision} />
                        </td>
                        <td className="px-4 py-2">
                          <DecisionBadge decision={row.risk_level || "LOW"} />
                        </td>
                        <td className="max-w-[260px] truncate px-4 py-2 text-foreground">
                          <RedactedText text={row.explanation} />
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-canvas">
                          <td colSpan={7} className="px-8 py-3">
                            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted">
                              <span>
                                Event: <strong className="text-foreground">{row.event_type}</strong> ·
                                Origin: <strong className="text-foreground">{row.origin_source || "—"}</strong>
                              </span>
                              {row.record_hash && (
                                <span className="font-mono text-[10px] text-subtle">
                                  SHA-256: {row.record_hash.slice(0, 18)}…
                                </span>
                              )}
                            </div>
                            <pre className="overflow-x-auto rounded border border-border bg-surface p-3 font-mono text-[11px] text-foreground">
                              {JSON.stringify(row.details, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={7}>
                    <EmptyState
                      icon={<FileSearch className="h-5 w-5" />}
                      title="No audit records found"
                      description="Adjust your search query, decision filter, or date range."
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="flex items-center justify-between border-t border-border bg-surface-subtle px-4 py-2.5 text-xs text-muted">
          <span>
            Showing {sortedItems.length} of {total} record(s) · Page {page + 1} of{" "}
            {totalPages}
          </span>
          <div className="flex items-center gap-2">
            <Button
              size="sm"
              variant="secondary"
              disabled={page === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
            >
              Previous
            </Button>
            <Button
              size="sm"
              variant="secondary"
              disabled={page + 1 >= totalPages}
              onClick={() => setPage((p) => p + 1)}
            >
              Next
            </Button>
          </div>
        </div>
      </Card>
    </AppShell>
  );
}

export default function AuditLogsPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-canvas" />}>
      <AuditLogsContent />
    </Suspense>
  );
}
