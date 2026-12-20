"use client";

import React, { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Building2, Network, Shield, UserPlus, Users } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  EmptyState,
  MetricTile,
  SectionHeader,
} from "@/components/ui/primitives";
import { apiFetch } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";

interface OrgProfile {
  id: string;
  name: string;
  slug: string;
  domain: string;
  industry: string;
  department_count: number;
  employee_count: number;
}

interface DepartmentItem {
  id: string;
  name: string;
  description: string;
  manager_email?: string | null;
  manager_name?: string | null;
  max_spend_usd: number;
  member_count: number;
}

interface EmployeeItem {
  id: string;
  email: string;
  full_name: string;
  job_title?: string | null;
  role: string;
  department?: string | null;
  manager_email?: string | null;
  manager_name?: string | null;
  is_active: boolean;
}

interface RoleItem {
  id: string;
  name: string;
  description: string;
  permissions: Record<string, boolean>;
}

export default function OrganizationPage() {
  const { toast } = useToast();
  const [deptName, setDeptName] = useState("");
  const [deptDesc, setDeptDesc] = useState("");
  const [deptBudget, setDeptBudget] = useState("2500");

  const [invEmail, setInvEmail] = useState("");
  const [invName, setInvName] = useState("");
  const [invRole, setInvRole] = useState("employee");
  const [invDeptId, setInvDeptId] = useState("");

  const profileQuery = useQuery<OrgProfile>({
    queryKey: ["org-profile"],
    queryFn: () => apiFetch("/api/org/profile"),
  });

  const deptsQuery = useQuery<{ items: DepartmentItem[] }>({
    queryKey: ["org-depts"],
    queryFn: () => apiFetch("/api/org/departments"),
  });

  const empQuery = useQuery<{ items: EmployeeItem[]; invitations: Array<{ id: string; email: string; role_name: string; status: string }> }>({
    queryKey: ["org-employees"],
    queryFn: () => apiFetch("/api/org/employees"),
  });

  const rolesQuery = useQuery<{ items: RoleItem[] }>({
    queryKey: ["org-roles"],
    queryFn: () => apiFetch("/api/org/roles"),
  });

  const createDeptMutation = useMutation({
    mutationFn: () =>
      apiFetch("/api/org/departments", {
        method: "POST",
        body: JSON.stringify({
          name: deptName.trim(),
          description: deptDesc.trim() || "Enterprise department",
          max_spend_usd: Number(deptBudget) || 2500,
        }),
      }),
    onSuccess: () => {
      toast({ title: "Department created", description: `${deptName} added to governance registry.`, kind: "success" });
      setDeptName("");
      setDeptDesc("");
      deptsQuery.refetch();
      profileQuery.refetch();
    },
    onError: (err) => toast({ title: "Create department failed", description: (err as Error).message, kind: "error" }),
  });

  const inviteMutation = useMutation({
    mutationFn: () =>
      apiFetch("/api/org/employees/invite", {
        method: "POST",
        body: JSON.stringify({
          email: invEmail.trim(),
          full_name: invName.trim(),
          role_name: invRole,
          department_id: invDeptId || null,
        }),
      }),
    onSuccess: () => {
      toast({ title: "Invitation issued", description: `Invite token recorded for ${invEmail}.`, kind: "success" });
      setInvEmail("");
      setInvName("");
      empQuery.refetch();
    },
    onError: (err) => toast({ title: "Invite failed", description: (err as Error).message, kind: "error" }),
  });

  const depts = deptsQuery.data?.items || [];
  const employees = empQuery.data?.items || [];
  const roles = rolesQuery.data?.items || [];
  const invitations = empQuery.data?.invitations || [];

  return (
    <AppShell
      title="Enterprise Organization & RBAC"
      subtitle="Manage organizational hierarchy, departments, granular employee permissions, and approval managers"
    >
      <div className="mb-5 grid gap-3 sm:grid-cols-4">
        <MetricTile label="Organization" value={profileQuery.data?.name || "—"} icon={<Building2 className="h-4 w-4" />} tone="primary" />
        <MetricTile label="Departments" value={depts.length} icon={<Network className="h-4 w-4" />} tone="neutral" />
        <MetricTile label="Active Employees" value={employees.filter((e) => e.is_active).length} icon={<Users className="h-4 w-4" />} tone="success" />
        <MetricTile label="RBAC Roles" value={roles.length} icon={<Shield className="h-4 w-4" />} tone="warning" />
      </div>

      <div className="mb-5 grid gap-5 lg:grid-cols-2">
        <Card>
          <SectionHeader title="Departments & Risk Budgets" description="Configurable spending limits and department risk tiers" />
          <div className="p-4">
            <div className="mb-4 grid gap-2 sm:grid-cols-4">
              <input
                type="text"
                placeholder="Name (e.g. Legal)"
                value={deptName}
                onChange={(e) => setDeptName(e.target.value)}
                className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground"
              />
              <input
                type="text"
                placeholder="Description"
                value={deptDesc}
                onChange={(e) => setDeptDesc(e.target.value)}
                className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground"
              />
              <input
                type="number"
                placeholder="Max Spend USD"
                value={deptBudget}
                onChange={(e) => setDeptBudget(e.target.value)}
                className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 font-mono text-xs text-foreground"
              />
              <Button size="sm" onClick={() => createDeptMutation.mutate()} disabled={!deptName.trim()} loading={createDeptMutation.isPending}>
                Add Dept
              </Button>
            </div>
            <div className="space-y-2">
              {depts.map((d) => (
                <div key={d.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface-subtle px-3 py-2 text-xs">
                  <div>
                    <span className="font-semibold text-foreground">{d.name}</span>
                    <p className="text-[11px] text-muted">Manager: {d.manager_name || "Unassigned"} · {d.member_count} members</p>
                  </div>
                  <div className="flex items-center gap-2 font-mono text-[11px]">
                    <span className="rounded border border-border px-1.5 py-0.5 text-muted">${(d.max_spend_usd ?? 1000).toLocaleString()} cap</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </Card>

        <Card>
          <SectionHeader title="Invite Employee" description="Provision new enterprise identities with assigned manager & department" />
          <div className="p-4 space-y-3">
            <div className="grid gap-2.5 sm:grid-cols-2">
              <input
                type="email"
                placeholder="employee@company.local"
                value={invEmail}
                onChange={(e) => setInvEmail(e.target.value)}
                className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
              />
              <input
                type="text"
                placeholder="Full Name"
                value={invName}
                onChange={(e) => setInvName(e.target.value)}
                className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
              />
              <select
                value={invRole}
                onChange={(e) => setInvRole(e.target.value)}
                className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
              >
                {roles.map((r) => (
                  <option key={r.id} value={r.name}>{r.name}</option>
                ))}
              </select>
              <select
                value={invDeptId}
                onChange={(e) => setInvDeptId(e.target.value)}
                className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground"
              >
                <option value="">Select department...</option>
                {depts.map((d) => (
                  <option key={d.id} value={d.id}>{d.name}</option>
                ))}
              </select>
            </div>
            <Button size="sm" onClick={() => inviteMutation.mutate()} disabled={!invEmail.trim() || !invName.trim()} loading={inviteMutation.isPending}>
              <UserPlus className="h-3.5 w-3.5" />
              Issue Enterprise Invitation
            </Button>
            {invitations.length > 0 && (
              <div className="mt-3 space-y-1.5 border-t border-border pt-3">
                <p className="text-[11px] font-medium text-muted">Recent Invitations</p>
                {invitations.slice(0, 4).map((inv) => (
                  <div key={inv.id} className="flex items-center justify-between text-[11px] text-muted">
                    <span className="font-mono text-foreground">{inv.email}</span>
                    <span>{inv.role_name} · {inv.status}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Card>
      </div>

      <Card className="overflow-hidden">
        <SectionHeader title="Reporting Hierarchy & Employee Directory" description="Self-approval is blocked unless explicitly enabled; manager chain powers approval routing" />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-surface-subtle text-[11px] text-muted">
              <tr>
                <th className="px-4 py-2.5 font-medium">Employee</th>
                <th className="px-4 py-2.5 font-medium">Job Title</th>
                <th className="px-4 py-2.5 font-medium">Role</th>
                <th className="px-4 py-2.5 font-medium">Department</th>
                <th className="px-4 py-2.5 font-medium">Reports To (Manager)</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {employees.length ? (
                employees.map((e) => (
                  <tr key={e.id} className="h-11 hover:bg-surface-hover">
                    <td className="px-4 py-2">
                      <p className="font-medium text-foreground">{e.full_name}</p>
                      <p className="font-mono text-[11px] text-subtle">{e.email}</p>
                    </td>
                    <td className="px-4 py-2 text-muted">{e.job_title || "—"}</td>
                    <td className="px-4 py-2 font-mono text-[11px] text-foreground">{e.role}</td>
                    <td className="px-4 py-2 text-muted">{e.department || "Unassigned"}</td>
                    <td className="px-4 py-2 font-mono text-[11px] text-muted">
                      {e.manager_email ? `${e.manager_name} (${e.manager_email})` : "Executive / Top"}
                    </td>
                    <td className="px-4 py-2">
                      <DecisionBadge decision={e.is_active ? "ACTIVE" : "REVOKED"} />
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6}>
                    <EmptyState icon={<Users className="h-5 w-5" />} title="No employees found" description="Seeded organization members will appear here." />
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
