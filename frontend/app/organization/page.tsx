"use client";

import React, { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowRightLeft,
  Building2,
  Check,
  Copy,
  KeyRound,
  Network,
  Plus,
  Shield,
  Sliders,
  UserPlus,
  Users,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  EmptyState,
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
import { apiFetch, setAuthSession } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { OrganizationSummary, SecurityPolicy, User, V3DashboardResponse } from "@/types";

type OrgTab = "workspaces" | "departments" | "employees" | "roles";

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
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<OrgTab>("workspaces");
  const [user, setUser] = useState<User | null>(null);

  const [newOrgName, setNewOrgName] = useState("");
  const [newOrgDomain, setNewOrgDomain] = useState("acme-tenant.local");
  const [newOrgIndustry, setNewOrgIndustry] = useState("Enterprise AI Security");

  const [deptName, setDeptName] = useState("");
  const [deptDesc, setDeptDesc] = useState("");
  const [deptBudget, setDeptBudget] = useState("2500");

  const [invEmail, setInvEmail] = useState("");
  const [invName, setInvName] = useState("");
  const [invRole, setInvRole] = useState("employee");
  const [invDeptId, setInvDeptId] = useState("");
  const [issuedToken, setIssuedToken] = useState<string | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);

  const [empSearch, setEmpSearch] = useState("");

  useEffect(() => {
    setUser(readStoredUser());
  }, []);

  const canManageOrg = hasUserPermission(user, "can_manage_organization");
  const canManageEmployees = hasUserPermission(user, "can_manage_employees");

  const myOrgsQuery = useQuery<{
    active_organization_id: string | null;
    items: OrganizationSummary[];
  }>({
    queryKey: ["org-my-organizations"],
    queryFn: () => apiFetch("/api/org/my-organizations"),
  });

  const profileQuery = useQuery<OrgProfile>({
    queryKey: ["org-profile"],
    queryFn: () => apiFetch("/api/org/profile"),
  });

  const deptsQuery = useQuery<{ items: DepartmentItem[] }>({
    queryKey: ["org-depts"],
    queryFn: () => apiFetch("/api/org/departments"),
  });

  const empQuery = useQuery<{
    items: EmployeeItem[];
    invitations: Array<{ id: string; email: string; role_name: string; status: string }>;
  }>({
    queryKey: ["org-employees"],
    queryFn: () => apiFetch("/api/org/employees"),
  });

  const rolesQuery = useQuery<{ items: RoleItem[] }>({
    queryKey: ["org-roles"],
    queryFn: () => apiFetch("/api/org/roles"),
  });

  const policiesQuery = useQuery<{ items: SecurityPolicy[] }>({
    queryKey: ["org-scoped-policies"],
    queryFn: () => apiFetch("/api/policies"),
  });

  const telemetryQuery = useQuery<V3DashboardResponse>({
    queryKey: ["org-scoped-dashboard"],
    queryFn: () => apiFetch("/api/v3/dashboard?range=7d"),
  });

  const notifySessionChanged = () => {
    setUser(readStoredUser());
    window.dispatchEvent(new Event("agentshield-session-updated"));
  };

  const createOrgMutation = useMutation({
    mutationFn: () =>
      apiFetch<{
        organization: { id: string; name: string };
        access_token: string;
        user: User;
      }>("/api/org", {
        method: "POST",
        body: JSON.stringify({
          name: newOrgName.trim(),
          domain: newOrgDomain.trim() || "enterprise.local",
          industry: newOrgIndustry.trim() || "Enterprise AI Security",
        }),
      }),
    onSuccess: async (res) => {
      setAuthSession(res.access_token, res.user);
      notifySessionChanged();
      setNewOrgName("");
      await queryClient.invalidateQueries();
      toast({
        title: "Isolated Organization Onboarded",
        description: `Switched active context to ${res.organization.name} with an isolated default SecurityPolicy.`,
        kind: "success",
      });
    },
    onError: (err) =>
      toast({
        title: "Organization onboarding failed",
        description: (err as Error).message,
        kind: "error",
      }),
  });

  const switchOrgMutation = useMutation({
    mutationFn: (organization_id: string) =>
      apiFetch<{
        active_organization_id: string;
        access_token: string;
        user: User;
      }>("/api/org/switch", {
        method: "POST",
        body: JSON.stringify({ organization_id }),
      }),
    onSuccess: async (res) => {
      setAuthSession(res.access_token, res.user);
      notifySessionChanged();
      await queryClient.invalidateQueries();
      toast({
        title: "Active Tenant Switched",
        description: `Now viewing ${res.user.organization_name || "selected organization"}.`,
        kind: "success",
      });
    },
    onError: (err) =>
      toast({
        title: "Tenant switch denied",
        description: (err as Error).message,
        kind: "error",
      }),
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
      toast({
        title: "Department created",
        description: `${deptName} added to active tenant governance registry.`,
        kind: "success",
      });
      setDeptName("");
      setDeptDesc("");
      deptsQuery.refetch();
      profileQuery.refetch();
    },
    onError: (err) =>
      toast({
        title: "Create department failed",
        description: (err as Error).message,
        kind: "error",
      }),
  });

  const inviteMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ email: string; invite_token: string }>("/api/org/employees/invite", {
        method: "POST",
        body: JSON.stringify({
          email: invEmail.trim(),
          full_name: invName.trim(),
          role_name: invRole,
          department_id: invDeptId || null,
        }),
      }),
    onSuccess: (res) => {
      setIssuedToken(res.invite_token);
      setCopiedToken(false);
      toast({
        title: "Invitation issued",
        description: `Tenant-scoped onboarding token generated for ${invEmail}.`,
        kind: "success",
      });
      setInvEmail("");
      setInvName("");
      empQuery.refetch();
    },
    onError: (err) =>
      toast({
        title: "Invite failed",
        description: (err as Error).message,
        kind: "error",
      }),
  });

  const toggleEmployeeActiveMutation = useMutation({
    mutationFn: (emp: EmployeeItem) =>
      apiFetch(`/api/org/employees/${emp.id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_active: !emp.is_active }),
      }),
    onSuccess: () => {
      toast({ title: "Employee status updated", kind: "success" });
      empQuery.refetch();
    },
    onError: (err) =>
      toast({
        title: "Update failed",
        description: (err as Error).message,
        kind: "error",
      }),
  });

  const myOrgs = myOrgsQuery.data?.items || [];
  const activeOrgId = myOrgsQuery.data?.active_organization_id || profileQuery.data?.id;
  const depts = deptsQuery.data?.items || [];
  const employees = empQuery.data?.items || [];
  const roles = rolesQuery.data?.items || [];
  const invitations = empQuery.data?.invitations || [];
  const policies = policiesQuery.data?.items || [];
  const kpis = telemetryQuery.data?.kpis;

  const filteredEmployees = employees.filter((e) => {
    const q = empSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      e.full_name.toLowerCase().includes(q) ||
      e.email.toLowerCase().includes(q) ||
      e.role.toLowerCase().includes(q) ||
      (e.department || "").toLowerCase().includes(q)
    );
  });

  const empColumns: Array<DataColumn<EmployeeItem>> = [
    {
      key: "name",
      header: "Employee",
      sortValue: (e) => e.full_name,
      render: (e) => (
        <div>
          <p className="font-medium text-foreground">{e.full_name}</p>
          <p className="font-mono text-[11px] text-subtle">{e.email}</p>
        </div>
      ),
    },
    {
      key: "job",
      header: "Job Title",
      render: (e) => <span className="text-muted">{e.job_title || "—"}</span>,
    },
    {
      key: "role",
      header: "Role",
      sortValue: (e) => e.role,
      render: (e) => <span className="font-mono text-[11px] text-foreground">{e.role}</span>,
    },
    {
      key: "dept",
      header: "Department",
      sortValue: (e) => e.department || "",
      render: (e) => <span className="text-muted">{e.department || "Unassigned"}</span>,
    },
    {
      key: "manager",
      header: "Reports To (Manager)",
      render: (e) => (
        <span className="font-mono text-[11px] text-muted">
          {e.manager_email ? `${e.manager_name} (${e.manager_email})` : "Executive / Top"}
        </span>
      ),
    },
    {
      key: "status",
      header: "Status",
      sortValue: (e) => (e.is_active ? "ACTIVE" : "REVOKED"),
      render: (e) => <DecisionBadge decision={e.is_active ? "ACTIVE" : "REVOKED"} />,
    },
    {
      key: "action",
      header: "Governance",
      align: "right",
      render: (e) => (
        <Button
          size="sm"
          variant="secondary"
          disabled={!canManageEmployees || toggleEmployeeActiveMutation.isPending}
          onClick={() => toggleEmployeeActiveMutation.mutate(e)}
        >
          <Shield className="h-3 w-3" />
          {e.is_active ? "Deactivate" : "Activate"}
        </Button>
      ),
    },
  ];

  return (
    <AppShell
      title="Organization & Tenant Governance"
      subtitle="Manage isolated PostgreSQL RLS tenant workspaces, departments, employee hierarchies, and granular RBAC roles"
    >
      {myOrgsQuery.isError && (
        <div className="mb-5">
          <ErrorState
            message={(myOrgsQuery.error as Error)?.message || "Failed to load tenant profile."}
            onRetry={() => myOrgsQuery.refetch()}
          />
        </div>
      )}

      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Active Organization"
          value={profileQuery.data?.name || "—"}
          icon={<Building2 className="h-4 w-4" />}
          tone="primary"
        />
        <MetricTile
          label="Tenant Departments"
          value={depts.length}
          icon={<Network className="h-4 w-4" />}
          tone="neutral"
        />
        <MetricTile
          label="Tenant Employees"
          value={employees.filter((e) => e.is_active).length}
          icon={<Users className="h-4 w-4" />}
          tone="success"
        />
        <MetricTile
          label="Tenant Policies / Agents"
          value={`${policies.length} / ${kpis?.registered_agents ?? 0}`}
          icon={<Sliders className="h-4 w-4" />}
          tone="warning"
        />
      </div>

      <PageTabs
        active={tab}
        onChange={setTab}
        tabs={[
          { key: "workspaces", label: "Workspaces & Hierarchy", badge: myOrgs.length, icon: Building2 },
          { key: "departments", label: "Departments & Budgets", badge: depts.length, icon: Network },
          { key: "employees", label: "Employees & Invites", badge: employees.length, icon: Users },
          { key: "roles", label: "Roles & RBAC Matrix", badge: roles.length, icon: KeyRound },
        ]}
      />

      {tab === "workspaces" && (
        <div className="space-y-5">
          <div className="grid gap-5 lg:grid-cols-2">
            <Card>
              <SectionHeader
                title="Authorized Tenant Workspaces"
                description="Switch active tenant context; all APIs, agents, policies, approvals, and audit chains re-scope strictly"
              />
              <div className="space-y-2.5 p-4">
                {myOrgs.length ? (
                  myOrgs.map((org) => {
                    const isCurrent = org.id === activeOrgId;
                    return (
                      <div
                        key={org.id}
                        className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-3.5 py-2.5 text-xs ${
                          isCurrent
                            ? "border-[#C62828]/40 bg-[#FEF2F2]/60 dark:bg-[#C62828]/10"
                            : "border-border bg-surface-subtle"
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="font-semibold text-foreground">{org.name}</span>
                            {isCurrent && (
                              <span className="rounded bg-[#C62828] px-1.5 py-0.5 text-[10px] font-bold uppercase text-white">
                                Active
                              </span>
                            )}
                          </div>
                          <p className="mt-0.5 font-mono text-[11px] text-muted">
                            @{org.domain} · role: {org.role} · {org.industry}
                          </p>
                        </div>
                        <Button
                          size="sm"
                          variant={isCurrent ? "secondary" : "primary"}
                          disabled={isCurrent}
                          loading={switchOrgMutation.isPending}
                          onClick={() => switchOrgMutation.mutate(org.id)}
                        >
                          <ArrowRightLeft className="h-3.5 w-3.5" />
                          {isCurrent ? "Selected" : "Switch"}
                        </Button>
                      </div>
                    );
                  })
                ) : (
                  <EmptyState
                    icon={<Building2 className="h-5 w-5" />}
                    title="No organizations linked"
                    description="Create your first isolated organization on the right."
                  />
                )}
              </div>
            </Card>

            <Card>
              <SectionHeader
                title="Create & Onboard New Organization"
                description="Provision an independent tenant boundary with an isolated default policy and owner RBAC membership"
              />
              <div className="space-y-3 p-4">
                <div className="grid gap-2.5 sm:grid-cols-3">
                  <input
                    type="text"
                    placeholder="Organization Name (e.g. NovaBank AI)"
                    value={newOrgName}
                    onChange={(e) => setNewOrgName(e.target.value)}
                    className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground sm:col-span-3"
                  />
                  <input
                    type="text"
                    placeholder="Corporate domain (novabank.local)"
                    value={newOrgDomain}
                    onChange={(e) => setNewOrgDomain(e.target.value)}
                    className="h-9 rounded-md border border-border bg-surface-subtle px-3 font-mono text-xs text-foreground sm:col-span-1"
                  />
                  <input
                    type="text"
                    placeholder="Industry"
                    value={newOrgIndustry}
                    onChange={(e) => setNewOrgIndustry(e.target.value)}
                    className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground sm:col-span-2"
                  />
                </div>
                <Button
                  size="sm"
                  onClick={() => createOrgMutation.mutate()}
                  disabled={newOrgName.trim().length < 2}
                  loading={createOrgMutation.isPending}
                >
                  <Plus className="h-3.5 w-3.5" />
                  Onboard Isolated Organization
                </Button>
                {telemetryQuery.data && (
                  <div className="rounded-lg border border-border bg-surface-subtle px-3 py-2 text-[11px] text-muted">
                    Tenant 7d Telemetry: <strong className="text-foreground">{kpis?.total_executions ?? 0}</strong> tool calls ·{" "}
                    <strong className="text-[#15803D]">{kpis?.allowed_actions ?? 0}</strong> allowed ·{" "}
                    <strong className="text-[#C62828]">{kpis?.blocked_actions ?? 0}</strong> blocked ·{" "}
                    <strong className="text-[#D97706]">{kpis?.pending_approvals ?? 0}</strong> pending approvals
                  </div>
                )}
              </div>
            </Card>
          </div>

          <div className="space-y-3">
            <SectionHeader
              title="Tenant Reporting Hierarchy & Employee Directory"
              description="Only members of the active organization appear here; cross-tenant assignments and self-approvals are rejected"
            />
            <DataTable
              rows={employees}
              columns={empColumns}
              rowKey={(r) => r.id}
              loading={empQuery.isLoading}
              pageSize={10}
              emptyTitle="No employees found"
              emptyDescription="Members onboarded into the active organization will appear here."
            />
          </div>
        </div>
      )}

      {tab === "departments" && (
        <div className="space-y-4">
          {!canManageOrg && (
            <AccessDeniedState
              permission="can_manage_organization"
              feature="Creating or editing organizational departments is restricted to organization administrators."
            />
          )}
          <Card>
            <SectionHeader
              title="Departments & Risk Budgets"
              description="Tenant-scoped spending limits and department risk tiers"
            />
            <div className="p-4">
              <div className="mb-4 grid gap-2 sm:grid-cols-4">
                <input
                  type="text"
                  disabled={!canManageOrg}
                  placeholder="Name (e.g. Legal)"
                  value={deptName}
                  onChange={(e) => setDeptName(e.target.value)}
                  className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground disabled:opacity-60"
                />
                <input
                  type="text"
                  disabled={!canManageOrg}
                  placeholder="Description"
                  value={deptDesc}
                  onChange={(e) => setDeptDesc(e.target.value)}
                  className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 text-xs text-foreground disabled:opacity-60"
                />
                <input
                  type="number"
                  disabled={!canManageOrg}
                  placeholder="Max Spend USD"
                  value={deptBudget}
                  onChange={(e) => setDeptBudget(e.target.value)}
                  className="h-9 rounded-md border border-border bg-surface-subtle px-2.5 font-mono text-xs text-foreground disabled:opacity-60"
                />
                <Button
                  size="sm"
                  onClick={() => createDeptMutation.mutate()}
                  disabled={!canManageOrg || !deptName.trim()}
                  loading={createDeptMutation.isPending}
                >
                  Add Dept
                </Button>
              </div>
              <div className="grid gap-2.5 md:grid-cols-2">
                {depts.map((d) => (
                  <div
                    key={d.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface-subtle px-3 py-2.5 text-xs"
                  >
                    <div>
                      <span className="font-semibold text-foreground">{d.name}</span>
                      <p className="text-[11px] text-muted">
                        Manager: {d.manager_name || "Unassigned"} · {d.member_count} members
                      </p>
                    </div>
                    <span className="rounded border border-border px-2 py-0.5 font-mono text-[11px] text-muted">
                      ${(d.max_spend_usd ?? 1000).toLocaleString()} cap
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </Card>
        </div>
      )}

      {tab === "employees" && (
        <div className="space-y-5">
          {!canManageEmployees && (
            <AccessDeniedState
              permission="can_manage_employees"
              feature="Inviting or deactivating employees is restricted to organization administrators."
            />
          )}
          <Card>
            <SectionHeader
              title="Invite Employee to Active Organization"
              description="Provision tenant-scoped identities with assigned RBAC role and department"
            />
            <div className="space-y-3 p-4">
              <div className="grid gap-2.5 sm:grid-cols-4">
                <input
                  type="email"
                  disabled={!canManageEmployees}
                  placeholder="employee@company.local"
                  value={invEmail}
                  onChange={(e) => setInvEmail(e.target.value)}
                  className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground disabled:opacity-60"
                />
                <input
                  type="text"
                  disabled={!canManageEmployees}
                  placeholder="Full Name"
                  value={invName}
                  onChange={(e) => setInvName(e.target.value)}
                  className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground disabled:opacity-60"
                />
                <select
                  disabled={!canManageEmployees}
                  value={invRole}
                  onChange={(e) => setInvRole(e.target.value)}
                  className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground disabled:opacity-60"
                >
                  {roles.map((r) => (
                    <option key={r.id} value={r.name}>
                      {r.name}
                    </option>
                  ))}
                </select>
                <select
                  disabled={!canManageEmployees}
                  value={invDeptId}
                  onChange={(e) => setInvDeptId(e.target.value)}
                  className="h-9 rounded-md border border-border bg-surface-subtle px-3 text-xs text-foreground disabled:opacity-60"
                >
                  <option value="">Select department...</option>
                  {depts.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name}
                    </option>
                  ))}
                </select>
              </div>
              <Button
                size="sm"
                onClick={() => inviteMutation.mutate()}
                disabled={!canManageEmployees || !invEmail.trim() || !invName.trim()}
                loading={inviteMutation.isPending}
              >
                <UserPlus className="h-3.5 w-3.5" />
                Issue Tenant Invitation
              </Button>

              {issuedToken && (
                <div className="flex items-center justify-between gap-2 rounded-lg border border-[#15803D]/30 bg-[#F0FDF4] px-3 py-2 text-[11px] dark:bg-[#15803D]/15">
                  <span className="truncate font-mono text-foreground">
                    One-Time Invite Token: {issuedToken}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(issuedToken);
                      setCopiedToken(true);
                    }}
                    className="inline-flex shrink-0 items-center gap-1 rounded border border-border bg-surface px-2 py-1 font-medium text-foreground"
                  >
                    {copiedToken ? <Check className="h-3 w-3 text-[#15803D]" /> : <Copy className="h-3 w-3" />}
                    {copiedToken ? "Copied" : "Copy"}
                  </button>
                </div>
              )}

              {invitations.length > 0 && (
                <div className="mt-3 space-y-1.5 border-t border-border pt-3">
                  <p className="text-[11px] font-medium text-muted">Recent Tenant Invitations</p>
                  {invitations.slice(0, 4).map((inv) => (
                    <div key={inv.id} className="flex items-center justify-between text-[11px] text-muted">
                      <span className="font-mono text-foreground">{inv.email}</span>
                      <span>
                        {inv.role_name} · {inv.status}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Card>

          <FilterToolbar
            search={empSearch}
            onSearchChange={setEmpSearch}
            searchPlaceholder="Filter tenant employees by name, email, role, or department..."
            hasActiveFilters={Boolean(empSearch)}
            onClear={() => setEmpSearch("")}
          />
          <DataTable
            rows={filteredEmployees}
            columns={empColumns}
            rowKey={(r) => r.id}
            loading={empQuery.isLoading}
            pageSize={12}
          />
        </div>
      )}

      {tab === "roles" && (
        <div className="grid gap-4 md:grid-cols-2">
          {roles.map((role) => (
            <Card key={role.id} className="p-4 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-sm font-semibold text-foreground">{role.name}</span>
                <span className="rounded border border-border bg-surface-subtle px-2 py-0.5 font-mono text-[10px] text-muted">
                  RBAC Role
                </span>
              </div>
              <p className="mt-1 text-muted">{role.description}</p>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {Object.entries(role.permissions || {}).map(([perm, enabled]) => (
                  <span
                    key={perm}
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                      enabled
                        ? "border-[#15803D]/30 bg-[#15803D]/10 text-[#15803D] dark:text-[#4ade80]"
                        : "border-border bg-surface-subtle text-subtle"
                    }`}
                  >
                    {enabled ? "✓ " : "— "}
                    {perm}
                  </span>
                ))}
              </div>
            </Card>
          ))}
        </div>
      )}
    </AppShell>
  );
}
