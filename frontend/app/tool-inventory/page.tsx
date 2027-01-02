"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { Search, Sliders, Wrench } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  EmptyState,
  MetricTile,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { ToolInventoryItem } from "@/types";

export default function ToolInventoryPage() {
  const [search, setSearch] = useState("");
  const [policyFilter, setPolicyFilter] = useState("");

  const toolsQuery = useQuery<{ total: number; items: ToolInventoryItem[] }>({
    queryKey: ["tool-inventory"],
    queryFn: () => apiFetch("/api/v2/gateway/tools"),
  });

  const items = toolsQuery.data?.items || [];
  const filtered = useMemo(() => {
    return items.filter((t) => {
      if (policyFilter && t.policy_mode !== policyFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          t.full_operation.toLowerCase().includes(q) ||
          t.description.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [items, search, policyFilter]);

  const allowedCount = items.filter((i) => i.policy_mode === "ALLOWED").length;
  const approvalCount = items.filter(
    (i) => i.policy_mode === "APPROVAL_REQUIRED"
  ).length;
  const blockedCount = items.filter(
    (i) => i.policy_mode === "BLOCKED" || i.policy_mode === "RESTRICTED"
  ).length;

  return (
    <AppShell
      title="Tool Inventory"
      subtitle="Registered gateway tool surfaces, Pydantic argument schemas, active policy enforcement modes, and live invocation counts"
      actions={
        <Link href="/policies">
          <Button variant="secondary" size="sm">
            <Sliders className="h-3.5 w-3.5" />
            Configure Policy Rules
          </Button>
        </Link>
      }
    >
      <div className="mb-5 grid gap-3 sm:grid-cols-4">
        <MetricTile label="Registered Operations" value={items.length} tone="primary" />
        <MetricTile label="Auto-Allowed" value={allowedCount} tone="success" />
        <MetricTile label="Approval-Gated" value={approvalCount} tone="warning" />
        <MetricTile label="Blocked / Restricted" value={blockedCount} tone="danger" />
      </div>

      <Card className="mb-5 p-3.5">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-subtle" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter tools or operations..."
              className="h-9 w-full rounded-md border border-border bg-surface-subtle pl-8 pr-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
            />
          </div>
          <select
            value={policyFilter}
            onChange={(e) => setPolicyFilter(e.target.value)}
            className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
          >
            <option value="">All Policy Modes</option>
            <option value="ALLOWED">ALLOWED</option>
            <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED</option>
            <option value="BLOCKED">BLOCKED</option>
            <option value="RESTRICTED">RESTRICTED</option>
          </select>
        </div>
      </Card>

      <Card className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-surface-subtle text-[11px] text-muted">
              <tr>
                <th className="px-5 py-2.5 font-medium">Tool Operation</th>
                <th className="px-5 py-2.5 font-medium">Description</th>
                <th className="px-5 py-2.5 font-medium">Schema Fields</th>
                <th className="px-5 py-2.5 font-medium">Default Risk</th>
                <th className="px-5 py-2.5 font-medium">Policy Mode</th>
                <th className="px-5 py-2.5 font-medium text-right">Calls / Blocked</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {filtered.length ? (
                filtered.map((t) => (
                  <tr key={t.full_operation} className="h-11 hover:bg-surface-hover">
                    <td className="px-5 py-2 font-mono text-[11px] font-medium text-foreground">
                      {t.full_operation}
                    </td>
                    <td className="px-5 py-2 text-muted">{t.description}</td>
                    <td className="px-5 py-2 font-mono text-[11px] text-subtle">
                      {t.schema_fields.length ? t.schema_fields.join(", ") : "none"}
                    </td>
                    <td className="px-5 py-2">
                      <DecisionBadge decision={t.default_risk} />
                    </td>
                    <td className="px-5 py-2">
                      <DecisionBadge decision={t.policy_mode} />
                    </td>
                    <td className="tabular-nums px-5 py-2 text-right font-mono text-muted">
                      {t.total_calls} /{" "}
                      <span className="text-[#DC4545]">{t.blocked_calls}</span>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6}>
                    <EmptyState
                      icon={<Wrench className="h-5 w-5" />}
                      title="No matching tools"
                      description="Adjust your search or policy mode filter."
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </AppShell>
  );
}
