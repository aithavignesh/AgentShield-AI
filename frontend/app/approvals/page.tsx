"use client";

import React, { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  ArrowUpRight,
  BellRing,
  CheckCircle2,
  Clock,
  ShieldAlert,
  UserCheck,
  XCircle,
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
import { ApprovalItem, User } from "@/types";

type ApprovalTab = "pending" | "history" | "delegation";

interface OrgEmployeeItem {
  id: string;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
}

export default function ApprovalsPage() {
  const { toast } = useToast();
  const [tab, setTab] = useState<ApprovalTab>("pending");
  const [user, setUser] = useState<User | null>(null);
  const [search, setSearch] = useState("");
  const [commentById, setCommentById] = useState<Record<string, string>>({});
  const [delegateTargetById, setDelegateTargetById] = useState<Record<string, string>>({});

  useEffect(() => {
    setUser(readStoredUser());
  }, []);

  const canApprove = hasUserPermission(user, "can_approve_actions");

  const approvalsQuery = useQuery<{ total: number; items: ApprovalItem[] }>({
    queryKey: ["approvals-all"],
    queryFn: () => apiFetch("/api/approvals?limit=100"),
    refetchInterval: 10_000,
  });

  const employeesQuery = useQuery<{ items: OrgEmployeeItem[] }>({
    queryKey: ["approvals-org-employees"],
    queryFn: () => apiFetch("/api/org/employees"),
  });

  const actionMutation = useMutation({
    mutationFn: ({
      id,
      action,
      body,
    }: {
      id: string;
      action: "approve" | "reject" | "revoke" | "escalate" | "cancel" | "delegate";
      body: Record<string, unknown>;
    }) =>
      apiFetch(`/api/approvals/${id}/${action}`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    onSuccess: (_, vars) => {
      toast({
        title: `Approval ${vars.action} completed`,
        description: "Deterministic decision bound to payload hash and recorded in audit log.",
        kind: "success",
      });
      approvalsQuery.refetch();
    },
    onError: (err) => {
      toast({
        title: "Approval action denied",
        description: (err as Error).message,
        kind: "error",
      });
    },
  });

  const reminderMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ reminders_sent?: number; escalated?: number }>("/api/approvals/process-reminders", {
        method: "POST",
      }),
    onSuccess: (res) => {
      toast({
        title: "SLA reminders processed",
        description: `Sent ${res.reminders_sent ?? 0} reminders · Escalated ${res.escalated ?? 0}.`,
        kind: "success",
      });
      approvalsQuery.refetch();
    },
    onError: (err) => {
      toast({
        title: "Reminder processing failed",
        description: (err as Error).message,
        kind: "error",
      });
    },
  });

  const items = approvalsQuery.data?.items || [];
  const pendingItems = items.filter((a) => a.status === "PENDING");
  const historyItems = items.filter((a) => a.status !== "PENDING");

  const filterRows = (list: ApprovalItem[]) => {
    const q = search.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (a) =>
        (a.action_code || "").toLowerCase().includes(q) ||
        (a.tool_name || "").toLowerCase().includes(q) ||
        (a.operation || "").toLowerCase().includes(q) ||
        (a.destination || "").toLowerCase().includes(q) ||
        (a.reason || "").toLowerCase().includes(q)
    );
  };

  const approvers = (employeesQuery.data?.items || []).filter(
    (e) => e.is_active && e.email !== user?.email
  );

  const historyColumns: Array<DataColumn<ApprovalItem>> = [
    {
      key: "action",
      header: "Action / Tool",
      sortValue: (r) => r.action_code || "",
      render: (r) => (
        <div>
          <p className="font-mono text-xs font-semibold text-foreground">
            {r.action_code || r.id.slice(0, 8)}
          </p>
          <p className="font-mono text-[11px] text-muted">
            {r.tool_name}.{r.operation}
          </p>
        </div>
      ),
    },
    {
      key: "status",
      header: "Status",
      sortValue: (r) => r.status,
      render: (r) => <DecisionBadge decision={r.status} />,
    },
    {
      key: "risk",
      header: "Risk",
      sortValue: (r) => r.risk_level || "LOW",
      render: (r) =>
        r.risk_level ? <DecisionBadge decision={r.risk_level} /> : <span className="text-muted">—</span>,
    },
    {
      key: "dest",
      header: "Destination",
      render: (r) => (
        <span className="font-mono text-[11px] text-foreground">
          {r.destination || "Internal"}
        </span>
      ),
    },
    {
      key: "exec",
      header: "Execution",
      render: (r) => (
        <span className="font-mono text-[11px] text-muted">
          {r.executed ? "EXECUTED" : r.execution_status || "NOT_EXECUTED"}
        </span>
      ),
    },
    {
      key: "decision",
      header: "Review Decision",
      render: (r) => (
        <div className="max-w-[240px]">
          <p className="truncate text-[11px] text-foreground">
            {r.decision_record?.comment || r.reason}
          </p>
          {r.decision_record?.decided_at && (
            <p className="font-mono text-[10px] text-subtle">
              {new Date(r.decision_record.decided_at).toLocaleString()}
            </p>
          )}
        </div>
      ),
    },
  ];

  return (
    <AppShell
      title="Human Approval Center"
      subtitle="Payload-bound human authorization, manager routing, delegation, escalation, and cryptographic hash validation"
      actions={
        canApprove ? (
          <Button
            size="sm"
            variant="secondary"
            loading={reminderMutation.isPending}
            onClick={() => reminderMutation.mutate()}
          >
            <BellRing className="h-3.5 w-3.5" />
            Process SLA Reminders
          </Button>
        ) : undefined
      }
    >
      {approvalsQuery.isError && (
        <div className="mb-5">
          <ErrorState
            message={(approvalsQuery.error as Error)?.message || "Failed to load approval requests."}
            onRetry={() => approvalsQuery.refetch()}
          />
        </div>
      )}

      {!canApprove && (
        <div className="mb-5">
          <AccessDeniedState
            permission="can_approve_actions"
            feature="Submitting approve, reject, delegate, or escalate decisions requires approval authorization. Self-approval is deterministically blocked."
          />
        </div>
      )}

      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Pending Approvals"
          value={pendingItems.length}
          icon={<Clock className="h-4 w-4" />}
          tone={pendingItems.length > 0 ? "warning" : "neutral"}
        />
        <MetricTile
          label="Approved & Executed"
          value={items.filter((a) => a.status === "APPROVED").length}
          icon={<CheckCircle2 className="h-4 w-4" />}
          tone="success"
        />
        <MetricTile
          label="Rejected / Revoked"
          value={items.filter((a) => ["REJECTED", "REVOKED", "CANCELLED"].includes(a.status)).length}
          icon={<XCircle className="h-4 w-4" />}
          tone="danger"
        />
        <MetricTile
          label="SLA Escalated"
          value={items.filter((a) => Boolean(a.escalation_approver_id)).length}
          icon={<ArrowUpRight className="h-4 w-4" />}
          tone="primary"
        />
      </div>

      <PageTabs
        active={tab}
        onChange={setTab}
        tabs={[
          { key: "pending", label: "Pending Queue", badge: pendingItems.length, icon: Clock },
          { key: "history", label: "Approval History", badge: historyItems.length, icon: CheckCircle2 },
          { key: "delegation", label: "Delegation & Escalation", badge: pendingItems.length, icon: UserCheck },
        ]}
      />

      <FilterToolbar
        search={search}
        onSearchChange={setSearch}
        searchPlaceholder="Filter approvals by action code, tool, destination, or reason..."
        hasActiveFilters={Boolean(search)}
        onClear={() => setSearch("")}
      />

      {tab === "pending" && (
        <div className="space-y-4">
          {filterRows(pendingItems).length ? (
            filterRows(pendingItems).map((req) => {
              const comment = commentById[req.id] || "";
              return (
                <Card key={req.id} className="p-5">
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="min-w-0 flex-1 space-y-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-[#C62828] dark:text-[#fca5a5]">
                          {req.action_code || req.id.slice(0, 8)}
                        </span>
                        <DecisionBadge decision={req.status} />
                        {req.risk_level && <DecisionBadge decision={req.risk_level} />}
                        <span className="rounded border border-border bg-surface-subtle px-2 py-0.5 font-mono text-[11px] text-foreground">
                          {req.tool_name}.{req.operation}
                        </span>
                        {typeof req.amount_usd === "number" && req.amount_usd > 0 && (
                          <span className="rounded border border-[#D97706]/30 bg-[#D97706]/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-[#D97706]">
                            ${req.amount_usd.toLocaleString()} USD · L{req.current_level ?? 1}/
                            {req.required_levels ?? 1}
                          </span>
                        )}
                      </div>
                      <p className="text-xs font-medium text-foreground">{req.reason}</p>
                      <div className="grid gap-2 text-[11px] text-muted sm:grid-cols-3">
                        <div>
                          <span className="text-subtle">Destination: </span>
                          <span className="font-mono text-foreground">{req.destination || "Internal"}</span>
                        </div>
                        <div>
                          <span className="text-subtle">Assigned Approver: </span>
                          <span className="font-mono text-foreground">
                            {req.assigned_approver_email || "Manager Queue"}
                          </span>
                        </div>
                        <div>
                          <span className="text-subtle">Payload Hash: </span>
                          <span className="font-mono text-foreground">
                            {req.payload_hash ? `${req.payload_hash.slice(0, 14)}…` : "bound"} (v{req.policy_version ?? 1})
                          </span>
                        </div>
                      </div>
                      {req.routing_reason && (
                        <p className="text-[11px] text-muted">
                          <span className="font-semibold text-foreground">Routing: </span>
                          {req.routing_reason}
                        </p>
                      )}
                      {req.sensitive_summary && req.sensitive_summary.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <ShieldAlert className="h-3.5 w-3.5 text-[#D97706]" />
                          {req.sensitive_summary.map((s, idx) => {
                            const label =
                              typeof s === "string"
                                ? s
                                : String((s as Record<string, unknown>).type || JSON.stringify(s));
                            return (
                              <span
                                key={`${label}-${idx}`}
                                className="rounded border border-[#D97706]/30 bg-[#D97706]/10 px-2 py-0.5 font-mono text-[10px] text-[#D97706]"
                              >
                                {label}
                              </span>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    <div className="flex w-full flex-col gap-2 sm:w-72">
                      <input
                        type="text"
                        disabled={!canApprove}
                        placeholder="Reviewer justification note..."
                        value={comment}
                        onChange={(e) =>
                          setCommentById((prev) => ({ ...prev, [req.id]: e.target.value }))
                        }
                        className="h-8 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground disabled:opacity-60"
                      />
                      <div className="flex flex-wrap gap-2">
                        <Button
                          size="sm"
                          disabled={!canApprove}
                          loading={actionMutation.isPending}
                          onClick={() =>
                            actionMutation.mutate({
                              id: req.id,
                              action: "approve",
                              body: { comment: comment || "Approved by security reviewer" },
                            })
                          }
                        >
                          Approve &amp; Execute
                        </Button>
                        <Button
                          size="sm"
                          variant="danger"
                          disabled={!canApprove}
                          loading={actionMutation.isPending}
                          onClick={() =>
                            actionMutation.mutate({
                              id: req.id,
                              action: "reject",
                              body: { comment: comment || "Rejected by reviewer" },
                            })
                          }
                        >
                          Reject
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          loading={actionMutation.isPending}
                          onClick={() =>
                            actionMutation.mutate({
                              id: req.id,
                              action: "cancel",
                              body: { reason: comment || "Cancelled by requester" },
                            })
                          }
                        >
                          Cancel
                        </Button>
                      </div>
                    </div>
                  </div>
                </Card>
              );
            })
          ) : (
            <Card className="p-8 text-center">
              <p className="text-sm font-medium text-foreground">No pending human approvals</p>
              <p className="mt-1 text-xs text-muted">
                Actions classified as REQUIRE_APPROVAL halt execution until explicitly reviewed here.
              </p>
            </Card>
          )}
        </div>
      )}

      {tab === "history" && (
        <DataTable
          rows={filterRows(historyItems)}
          columns={historyColumns}
          rowKey={(r) => r.id}
          loading={approvalsQuery.isLoading}
          pageSize={12}
          emptyTitle="No completed approval decisions yet"
          emptyDescription="Approved, rejected, revoked, or cancelled requests appear here with payload hash bindings."
        />
      )}

      {tab === "delegation" && (
        <Card>
          <SectionHeader
            title="Delegate or Escalate Pending Approvals"
            description="Reassign review authority to another active tenant member or escalate up the reporting chain"
          />
          <div className="divide-y divide-border">
            {filterRows(pendingItems).length ? (
              filterRows(pendingItems).map((req) => (
                <div
                  key={req.id}
                  className="flex flex-wrap items-center justify-between gap-3 p-4 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-foreground">
                        {req.action_code || req.id.slice(0, 8)}
                      </span>
                      <DecisionBadge decision={req.status} />
                      <span className="font-mono text-[11px] text-muted">
                        {req.tool_name}.{req.operation}
                      </span>
                    </div>
                    <p className="mt-1 text-muted">
                      Assigned: {req.assigned_approver_email || "Manager Queue"} · Reminders:{" "}
                      {req.reminder_count ?? 0}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      aria-label="Delegate target"
                      disabled={!canApprove}
                      value={delegateTargetById[req.id] || ""}
                      onChange={(e) =>
                        setDelegateTargetById((prev) => ({ ...prev, [req.id]: e.target.value }))
                      }
                      className="h-8 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground"
                    >
                      <option value="">Select delegate approver...</option>
                      {approvers.map((emp) => (
                        <option key={emp.id} value={emp.id}>
                          {emp.full_name} ({emp.role})
                        </option>
                      ))}
                    </select>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={!canApprove || !delegateTargetById[req.id]}
                      loading={actionMutation.isPending}
                      onClick={() =>
                        actionMutation.mutate({
                          id: req.id,
                          action: "delegate",
                          body: {
                            delegate_to_user_id: delegateTargetById[req.id],
                            reason: "Delegated from Approval Center",
                          },
                        })
                      }
                    >
                      Delegate
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={!canApprove}
                      loading={actionMutation.isPending}
                      onClick={() =>
                        actionMutation.mutate({
                          id: req.id,
                          action: "escalate",
                          body: { reason: "Manual SLA escalation" },
                        })
                      }
                    >
                      <ArrowUpRight className="h-3.5 w-3.5" />
                      Escalate
                    </Button>
                  </div>
                </div>
              ))
            ) : (
              <div className="p-8 text-center text-xs text-muted">
                No pending approval requests available for delegation or escalation.
              </div>
            )}
          </div>
        </Card>
      )}
    </AppShell>
  );
}
