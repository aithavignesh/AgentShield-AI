"use client";

import React, { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Check, CheckSquare, ShieldOff, X } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  ConfirmDialog,
  DecisionBadge,
  EmptyState,
  RedactedText,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { ApprovalItem } from "@/types";

export default function ApprovalsPage() {
  const { toast } = useToast();
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [comments, setComments] = useState<Record<string, string>>({});
  const [delegateUserId, setDelegateUserId] = useState<Record<string, string>>({});
  const [banner, setBanner] = useState<{ ok: boolean; text: string } | null>(null);
  const [confirmTarget, setConfirmTarget] = useState<{
    id: string;
    action: "reject" | "revoke";
    label: string;
  } | null>(null);

  const approvalsQuery = useQuery<{ items: ApprovalItem[] }>({
    queryKey: ["approvals", statusFilter],
    queryFn: () =>
      apiFetch(
        `/api/approvals${statusFilter ? `?status=${statusFilter}` : ""}`
      ),
  });

  const employeesQuery = useQuery<{ items: Array<{ id: string; email: string; full_name: string; role: string }> }>({
    queryKey: ["org-employees-mini"],
    queryFn: () => apiFetch("/api/org/employees"),
  });

  const decideMutation = useMutation({
    mutationFn: ({
      id,
      action,
      comment,
    }: {
      id: string;
      action: "approve" | "reject" | "revoke";
      comment: string;
    }) =>
      apiFetch<Record<string, unknown>>(`/api/approvals/${id}/${action}`, {
        method: "POST",
        body: JSON.stringify({ comment }),
      }),
    onSuccess: (data: Record<string, unknown>, vars) => {
      const msg =
        vars.action === "approve"
          ? data?.status === "PENDING"
            ? `Level approved (${data.current_level}/${data.required_levels}); awaiting executive escalation review.`
            : "Action approved, payload hash verified, and executed in simulator."
          : `Approval request ${vars.action}ed.`;
      setBanner({ ok: true, text: msg });
      toast({
        title: `Approval ${vars.action}ed`,
        description: msg,
        kind: vars.action === "approve" ? "success" : "info",
      });
      setConfirmTarget(null);
      approvalsQuery.refetch();
    },
    onError: (err) => {
      setBanner({ ok: false, text: (err as Error).message });
      toast({ title: "Decision failed", description: (err as Error).message, kind: "error" });
      setConfirmTarget(null);
    },
  });

  const workflowActionMutation = useMutation({
    mutationFn: ({
      id,
      op,
      body,
    }: {
      id: string;
      op: "delegate" | "escalate" | "cancel";
      body: Record<string, unknown>;
    }) =>
      apiFetch(`/api/approvals/${id}/${op}`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    onSuccess: (_data, vars) => {
      toast({ title: `Request ${vars.op}d`, description: `Approval ${vars.id.slice(0, 8)} updated.`, kind: "success" });
      approvalsQuery.refetch();
    },
    onError: (err) => toast({ title: "Workflow action failed", description: (err as Error).message, kind: "error" }),
  });

  const reminderMutation = useMutation({
    mutationFn: () => apiFetch<{ reminders_sent: number; expired_count: number }>("/api/approvals/process-reminders", { method: "POST" }),
    onSuccess: (res) => {
      toast({
        title: "Reminders & TTL processed",
        description: `Sent ${res.reminders_sent} reminder(s), expired ${res.expired_count} stale request(s).`,
        kind: "info",
      });
      approvalsQuery.refetch();
    },
  });

  return (
    <AppShell
      title="Approval Center"
      subtitle="Manager-routed, multi-level HITL approvals bound to SHA-256 payload hash, agent identity, policy version, and TTL"
      actions={
        <Button variant="secondary" size="sm" onClick={() => reminderMutation.mutate()} loading={reminderMutation.isPending}>
          Process Reminders &amp; Expiry
        </Button>
      }
    >
      <div className="mb-5 flex flex-wrap gap-1.5">
        {["", "PENDING", "APPROVED", "REJECTED", "CANCELLED", "INVALIDATED", "EXPIRED", "REVOKED"].map(
          (st) => (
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
              {st || "All Requests"}
            </button>
          )
        )}
      </div>

      {banner && (
        <div
          className={`mb-5 rounded-md border px-4 py-2.5 text-xs ${
            banner.ok
              ? "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#16A34A] dark:text-[#4ade80]"
              : "border-[#DC4545]/30 bg-[#DC4545]/10 text-[#DC4545] dark:text-[#f87171]"
          }`}
        >
          {banner.text}
        </div>
      )}

      <div className="space-y-4">
        {approvalsQuery.isLoading ? (
          <Card className="p-6 text-xs text-muted">
            Loading approval queue...
          </Card>
        ) : approvalsQuery.isError ? (
          <Card className="p-6 text-xs text-[#DC4545] dark:text-[#f87171]">
            Failed to load approval requests:{" "}
            {(approvalsQuery.error as Error).message}
          </Card>
        ) : approvalsQuery.data?.items?.length ? (
          approvalsQuery.data.items.map((item) => (
            <Card key={item.id} className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-[#C62828] dark:text-[#f87171]">
                      {item.action_code}
                    </span>
                    <span className="font-mono text-xs font-semibold text-foreground">
                      {item.tool_name}.{item.operation}
                    </span>
                    <DecisionBadge decision={item.status} />
                    <span className="rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-muted">
                      Policy v{item.policy_version}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs text-muted">{item.reason}</p>
                </div>
                <span className="font-mono text-[11px] text-subtle">
                  SHA-256: {item.payload_hash.slice(0, 14)}…
                </span>
              </div>

              <div className="mt-4 grid gap-3 text-xs md:grid-cols-4">
                <div className="rounded-md border border-border bg-surface-subtle p-3">
                  <span className="font-medium text-foreground">
                    Origin &amp; Destination
                  </span>
                  <p className="mt-1 text-muted">Origin: {item.origin_source_type}</p>
                  <p className="mt-0.5 text-muted">
                    Destination: {item.destination || "Internal / N/A"}
                  </p>
                </div>
                <div className="rounded-md border border-border bg-surface-subtle p-3">
                  <span className="font-medium text-foreground">
                    Manager Routing &amp; SLA
                  </span>
                  <p className="mt-1 text-muted">
                    Approver: {item.assigned_approver_email || "Any Authorized Approver"}
                  </p>
                  <p className="mt-0.5 text-muted">
                    Level: {item.current_level ?? 1}/{item.required_levels ?? 1} · {item.approval_category || "POLICY"} · ${(item.amount_usd ?? 0).toLocaleString()}
                  </p>
                  {item.routing_reason && (
                    <p className="mt-0.5 text-[11px] text-subtle">{item.routing_reason}</p>
                  )}
                </div>
                <div className="rounded-md border border-border bg-surface-subtle p-3">
                  <span className="font-medium text-foreground">Action Payload</span>
                  <div className="mt-1 overflow-x-auto font-mono text-[11px] text-foreground">
                    <RedactedText text={JSON.stringify(item.arguments)} />
                  </div>
                </div>
                <div className="rounded-md border border-border bg-surface-subtle p-3">
                  <span className="font-medium text-foreground">Execution State</span>
                  <p className="mt-1 text-muted">Status: {item.execution_status}</p>
                  <p className="mt-0.5 text-muted">
                    Executed: {item.executed ? "YES (Simulated)" : "NO"} · Reminders: {item.reminder_count ?? 0}
                  </p>
                </div>
              </div>

              {item.status === "PENDING" ? (
                <div className="mt-4 flex flex-wrap items-center gap-2.5 border-t border-border pt-4">
                  <input
                    type="text"
                    placeholder="Reviewer justification (optional)..."
                    value={comments[item.id] || ""}
                    onChange={(e) =>
                      setComments((prev) => ({
                        ...prev,
                        [item.id]: e.target.value,
                      }))
                    }
                    className="h-9 flex-1 min-w-[220px] rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground focus:border-[#C62828] focus:outline-none"
                  />
                  <Button
                    variant="success"
                    size="sm"
                    loading={decideMutation.isPending}
                    onClick={() =>
                      decideMutation.mutate({
                        id: item.id,
                        action: "approve",
                        comment: comments[item.id] || "",
                      })
                    }
                  >
                    <Check className="h-3.5 w-3.5" />
                    Approve &amp; Execute
                  </Button>
                  <Button
                    variant="danger"
                    size="sm"
                    onClick={() =>
                      setConfirmTarget({
                        id: item.id,
                        action: "reject",
                        label: `${item.action_code} (${item.tool_name}.${item.operation})`,
                      })
                    }
                  >
                    <X className="h-3.5 w-3.5" />
                    Reject
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() =>
                      setConfirmTarget({
                        id: item.id,
                        action: "revoke",
                        label: `${item.action_code} (${item.tool_name}.${item.operation})`,
                      })
                    }
                  >
                    <ShieldOff className="h-3.5 w-3.5" />
                    Revoke
                  </Button>
                  <div className="flex w-full flex-wrap items-center gap-2 pt-1">
                    <select
                      value={delegateUserId[item.id] || ""}
                      onChange={(e) => setDelegateUserId((p) => ({ ...p, [item.id]: e.target.value }))}
                      className="h-8 rounded-md border border-border bg-surface-subtle px-2 text-xs text-foreground"
                    >
                      <option value="">Delegate to colleague/approver...</option>
                      {(employeesQuery.data?.items || []).map((emp) => (
                        <option key={emp.id} value={emp.id}>{emp.full_name} ({emp.role})</option>
                      ))}
                    </select>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={!delegateUserId[item.id]}
                      onClick={() =>
                        workflowActionMutation.mutate({
                          id: item.id,
                          op: "delegate",
                          body: { delegate_to_user_id: delegateUserId[item.id], reason: comments[item.id] || "Delegated review" },
                        })
                      }
                    >
                      Delegate
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() =>
                        workflowActionMutation.mutate({
                          id: item.id,
                          op: "escalate",
                          body: { reason: comments[item.id] || "Escalated for executive review" },
                        })
                      }
                    >
                      Escalate
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() =>
                        workflowActionMutation.mutate({
                          id: item.id,
                          op: "cancel",
                          body: { reason: comments[item.id] || "Cancelled" },
                        })
                      }
                    >
                      Cancel
                    </Button>
                  </div>
                </div>
              ) : (
                item.decision_record && (
                  <div className="mt-3 rounded-md border border-border bg-surface-subtle px-3 py-2 text-xs text-muted">
                    Reviewed as{" "}
                    <strong className="text-foreground">
                      {item.decision_record.decision}
                    </strong>
                    {item.decision_record.comment
                      ? ` — "${item.decision_record.comment}"`
                      : ""}
                  </div>
                )
              )}
            </Card>
          ))
        ) : (
          <Card>
            <EmptyState
              icon={<CheckSquare className="h-5 w-5" />}
              title="No approval requests found"
              description="Ask the AI Agent to send an internal email to cfo@agentshield.local to test the approval queue."
            />
          </Card>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(confirmTarget)}
        title={
          confirmTarget?.action === "revoke"
            ? `Revoke ${confirmTarget.label}?`
            : `Reject ${confirmTarget?.label}?`
        }
        description="This action will remain blocked and will not execute in the tool simulator."
        confirmLabel={confirmTarget?.action === "revoke" ? "Revoke" : "Reject"}
        variant="danger"
        loading={decideMutation.isPending}
        onCancel={() => setConfirmTarget(null)}
        onConfirm={() => {
          if (!confirmTarget) return;
          decideMutation.mutate({
            id: confirmTarget.id,
            action: confirmTarget.action,
            comment: comments[confirmTarget.id] || "",
          });
        }}
      />
    </AppShell>
  );
}
