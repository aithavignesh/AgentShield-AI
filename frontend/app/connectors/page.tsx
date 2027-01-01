"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  Activity,
  Blocks,
  CheckCircle2,
  Code2,
  KeyRound,
  Link2,
  Play,
  Plug,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Trash2,
  Unplug,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  ConfirmDialog,
  CopyButton,
  DecisionBadge,
  MetricTile,
  SectionHeader,
} from "@/components/ui/primitives";
import {
  DataColumn,
  DataTable,
  ErrorState,
  HonestCapabilityBanner,
  PageTabs,
} from "@/components/soc";
import { apiFetch, getApiBase } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { ExternalAgent, OrganizationSummary } from "@/types";

type ConnectorsTab = "platforms" | "connections" | "activity";

interface PlatformCatalogItem {
  slug: string;
  name: string;
  category: string;
  connection_methods: string[];
  default_method: string;
  support_tier: string;
  verification_status: string;
  verification_label: string;
  support_label: string;
  auth_modes: string[];
  summary: string;
  requirements: string;
  limitations: string;
  official_docs_url: string;
}

interface PlatformConnectionItem {
  id: string;
  organization_id: string | null;
  organization_name: string | null;
  agent_id: string;
  agent_code: string | null;
  agent_name: string | null;
  agent_status: string;
  auth_status: string;
  key_expires_at: string | null;
  api_key_prefix: string | null;
  platform_slug: string;
  platform_name: string;
  display_name: string;
  connection_method: string;
  supported_protocol: string;
  support_tier: string;
  verification_status: string;
  auth_mode: string;
  allowed_tools: string[];
  permitted_tools_detail: Array<{
    mcp_name: string;
    tool: string | null;
    operation: string | null;
    read_only: boolean;
    destructive: boolean;
  }>;
  policy_status: {
    name: string;
    version: number;
    enforcement_mode: string;
    ai_threat_detection_enabled: boolean;
  } | null;
  external_telemetry: {
    handshake_observed: boolean;
    discovery_observed: boolean;
    tool_call_observed: boolean;
    client_name: string | null;
    client_version: string | null;
    client_ip: string | null;
    last_protocol_version: string | null;
    last_external_event_at: string | null;
    external_call_count: number;
  };
  status: string;
  last_tested_at: string | null;
  last_test_ok: boolean;
  last_test_summary: string | null;
  last_activity_at: string | null;
  revoked_at: string | null;
  issued_api_key?: string;
  discovered_tool_names?: string[];
  endpoints: {
    mcp_url: string;
    oauth_metadata_url: string;
    gateway_tool_call_url: string;
    openapi_export_url: string;
  };
  created_at: string | null;
}

interface ConnectorActivityResponse {
  connection_id: string;
  agent_id: string;
  tool_calls: Array<{
    id: string;
    action_code: string;
    tool_name: string;
    operation: string;
    execution_status: string;
    executed: boolean;
    created_at: string | null;
  }>;
  security_events: Array<{
    id: string;
    event_type: string;
    severity: string;
    decision: string | null;
    title: string;
    summary: string;
    created_at: string | null;
  }>;
}

const TOOL_SURFACES = [
  "email",
  "file_manager",
  "database",
  "web_search",
  "web_content",
  "github",
  "cloud_storage",
];

const METHOD_LABELS: Record<string, string> = {
  mcp_streamable_http: "Remote MCP (Streamable HTTP)",
  openapi_action: "OpenAPI 3.1 Custom Action",
  function_calling: "Function Declarations / Tool Calls",
  sdk_adapter: "AgentShield SDK Adapter",
  rest_api: "Signed REST Gateway v2",
};

export default function ConnectorsDashboardPage() {
  const { toast } = useToast();
  const [tab, setTab] = useState<ConnectorsTab>("platforms");
  const [wizardOpen, setWizardOpen] = useState(false);
  const [selectedPlatform, setSelectedPlatform] = useState<PlatformCatalogItem | null>(null);
  const [displayName, setDisplayName] = useState("");
  const [connectionMethod, setConnectionMethod] = useState("mcp_streamable_http");
  const [authMode, setAuthMode] = useState("agent_api_key_bearer");
  const [boundAgentId, setBoundAgentId] = useState("");
  const [allowedTools, setAllowedTools] = useState<string[]>([
    "email",
    "file_manager",
    "database",
    "web_search",
  ]);
  const [issuedSecretOnce, setIssuedSecretOnce] = useState<string | null>(null);

  // Selected connection inspector state
  const [activeConnId, setActiveConnId] = useState<string>("");
  const [testApiKeyInput, setTestApiKeyInput] = useState("");
  const [exportFormat, setExportFormat] = useState<"auto" | "mcp" | "openapi" | "gemini" | "sdk">("auto");
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [permToolsDraft, setPermToolsDraft] = useState<string[]>([]);

  const catalogQuery = useQuery<{ total: number; items: PlatformCatalogItem[] }>({
    queryKey: ["platform-connectors-catalog"],
    queryFn: () => apiFetch("/api/v2/platform-connectors/catalog"),
  });

  const connectionsQuery = useQuery<{ total: number; items: PlatformConnectionItem[] }>({
    queryKey: ["platform-connectors-list"],
    queryFn: () => apiFetch("/api/v2/platform-connectors/connections"),
  });

  const agentsQuery = useQuery<{ items: ExternalAgent[] }>({
    queryKey: ["platform-connectors-agents"],
    queryFn: () => apiFetch("/api/v2/gateway/agents"),
  });

  const orgsQuery = useQuery<{
    active_organization_id: string | null;
    items: OrganizationSummary[];
  }>({
    queryKey: ["platform-connectors-orgs"],
    queryFn: () => apiFetch("/api/org/my-organizations"),
  });

  const connections = connectionsQuery.data?.items || [];
  const selectedConn =
    connections.find((c) => c.id === activeConnId) || connections[0] || null;

  const activityQuery = useQuery<ConnectorActivityResponse>({
    queryKey: ["platform-connector-activity", selectedConn?.id],
    queryFn: () =>
      apiFetch(`/api/v2/platform-connectors/connections/${selectedConn!.id}/activity`),
    enabled: Boolean(selectedConn?.id),
  });

  const exportQuery = useQuery<Record<string, unknown>>({
    queryKey: ["platform-connector-export", selectedConn?.id, exportFormat],
    queryFn: () =>
      apiFetch(
        `/api/v2/platform-connectors/connections/${selectedConn!.id}/export?format=${exportFormat}`
      ),
    enabled: Boolean(selectedConn?.id),
  });

  const createMutation = useMutation({
    mutationFn: () => {
      if (!selectedPlatform) throw new Error("Choose an AI platform first.");
      return apiFetch<PlatformConnectionItem>("/api/v2/platform-connectors/connections", {
        method: "POST",
        body: JSON.stringify({
          platform_slug: selectedPlatform.slug,
          display_name: displayName.trim() || `${selectedPlatform.name} Connector`,
          connection_method: connectionMethod,
          auth_mode: authMode,
          agent_id: boundAgentId || null,
          allowed_tools: allowedTools,
        }),
      });
    },
    onSuccess: (created) => {
      setIssuedSecretOnce(created.issued_api_key || null);
      setActiveConnId(created.id);
      setPermToolsDraft(created.allowed_tools || []);
      setTab("connections");
      setWizardOpen(false);
      connectionsQuery.refetch();
      agentsQuery.refetch();
      toast({
        title: "Connector created (PENDING_TEST)",
        description: "Run the live MCP/Gateway probe to mark this connection verified.",
        kind: "info",
      });
    },
    onError: (err) => {
      toast({
        title: "Failed to create connector",
        description: (err as Error).message,
        kind: "error",
      });
    },
  });

  const testMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch<PlatformConnectionItem>(`/api/v2/platform-connectors/connections/${id}/test`, {
        method: "POST",
        body: JSON.stringify(testApiKeyInput.trim() ? { api_key: testApiKeyInput.trim() } : {}),
      }),
    onSuccess: (res) => {
      connectionsQuery.refetch();
      activityQuery.refetch();
      toast({
        title:
          res.status === "CONNECTED"
            ? "External Client & Gateway Verified (CONNECTED)"
            : "Local Protocol Probe Passed (PROTOCOL_VERIFIED_LOCAL)",
        description:
          res.last_test_summary ||
          "Local handshake verified; external client traffic will mark this CONNECTED.",
        kind: "success",
      });
    },
    onError: (err) => {
      connectionsQuery.refetch();
      toast({
        title: "Connection Test Failed",
        description: (err as Error).message,
        kind: "error",
      });
    },
  });

  const updateToolsMutation = useMutation({
    mutationFn: ({ id, tools }: { id: string; tools: string[] }) =>
      apiFetch(`/api/v2/platform-connectors/connections/${id}/tools`, {
        method: "PATCH",
        body: JSON.stringify({ allowed_tools: tools }),
      }),
    onSuccess: () => {
      connectionsQuery.refetch();
      exportQuery.refetch();
      toast({ title: "Tool permissions synced to Gateway & MCP", kind: "success" });
    },
    onError: (err) => {
      toast({
        title: "Permission update failed",
        description: (err as Error).message,
        kind: "error",
      });
    },
  });

  const disconnectMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/api/v2/platform-connectors/connections/${id}/disconnect`, { method: "POST" }),
    onSuccess: () => {
      connectionsQuery.refetch();
      activityQuery.refetch();
      toast({ title: "Connector disconnected", kind: "info" });
    },
    onError: (err) => {
      toast({
        title: "Disconnect failed",
        description: (err as Error).message,
        kind: "error",
      });
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/api/v2/platform-connectors/connections/${id}/revoke`, { method: "POST" }),
    onSuccess: () => {
      setConfirmRevokeId(null);
      connectionsQuery.refetch();
      agentsQuery.refetch();
      activityQuery.refetch();
      toast({
        title: "Credentials revoked permanently",
        description: "Bound ExternalAgent revoked and blocked from MCP and REST gateway calls.",
        kind: "success",
      });
    },
    onError: (err) => {
      toast({
        title: "Revocation failed",
        description: (err as Error).message,
        kind: "error",
      });
    },
  });

  const openWizardForPlatform = (platform: PlatformCatalogItem) => {
    setSelectedPlatform(platform);
    setDisplayName(`${platform.name} Gateway Connector`);
    setConnectionMethod(platform.default_method);
    setAuthMode(platform.auth_modes[0] || "agent_api_key_bearer");
    setBoundAgentId("");
    setAllowedTools(["email", "file_manager", "database", "web_search"]);
    setWizardOpen(true);
  };

  const toggleTool = (list: string[], val: string, setter: (next: string[]) => void) => {
    setter(list.includes(val) ? list.filter((x) => x !== val) : [...list, val]);
  };

  const externalVerifiedCount = connections.filter((c) => c.status === "CONNECTED").length;
  const localVerifiedCount = connections.filter(
    (c) => c.status === "PROTOCOL_VERIFIED_LOCAL"
  ).length;
  const pendingOrFailed = connections.filter(
    (c) => c.status === "PENDING_TEST" || c.status === "TEST_FAILED"
  ).length;
  const activeOrg = (orgsQuery.data?.items || []).find(
    (o) => o.id === orgsQuery.data?.active_organization_id
  );

  const activityColumns: Array<
    DataColumn<ConnectorActivityResponse["tool_calls"][number]>
  > = [
    {
      key: "code",
      header: "Action ID",
      sortValue: (r) => r.action_code,
      render: (r) => (
        <span className="font-mono text-xs font-semibold text-[#C62828] dark:text-[#fca5a5]">
          {r.action_code}
        </span>
      ),
    },
    {
      key: "op",
      header: "Tool / Operation",
      sortValue: (r) => `${r.tool_name}.${r.operation}`,
      render: (r) => (
        <span className="font-mono text-xs text-foreground">
          {r.tool_name}.{r.operation}
        </span>
      ),
    },
    {
      key: "status",
      header: "Decision / Exec",
      sortValue: (r) => r.execution_status,
      render: (r) => <DecisionBadge decision={r.execution_status} />,
    },
    {
      key: "executed",
      header: "Executed",
      render: (r) => (
        <span className="font-mono text-[11px] text-muted">{r.executed ? "YES" : "NO"}</span>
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

  const apiBase = getApiBase();

  return (
    <AppShell
      title="Connect AI Tools"
      subtitle="Universal Remote MCP Server, OpenAPI GPT/Copilot actions, Gemini declarations, and fail-closed SDK bindings"
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <Link href="/integrations">
            <Button size="sm" variant="secondary">
              SDK Integration Wizard
            </Button>
          </Link>
          <Link href="/connected-services">
            <Button size="sm" variant="secondary">
              OAuth Data Sources
            </Button>
          </Link>
        </div>
      }
    >
      <HonestCapabilityBanner
        title="Verified Connectivity & Honest Boundary Guarantee"
        description="Remote MCP (`/mcp`) and REST Gateway (`/api/v2/gateway/tool-call`) verify locally in full. Cloud SaaS products (ChatGPT Actions, Claude.ai web, Copilot Studio, Mistral Le Chat) require a publicly reachable HTTPS deployment; AgentShield only protects operations explicitly routed through its gateway."
      />

      {catalogQuery.isError && (
        <div className="mb-5">
          <ErrorState
            message={(catalogQuery.error as Error)?.message || "Unable to load AI platform catalog."}
            onRetry={() => catalogQuery.refetch()}
          />
        </div>
      )}

      {/* KPI Row */}
      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Supported AI Platforms"
          value={catalogQuery.data?.total ?? 0}
          sublabel="MCP, OpenAPI, Gemini, SDK adapters"
          icon={<Blocks className="h-4 w-4" />}
          tone="primary"
        />
        <MetricTile
          label="External Verified"
          value={externalVerifiedCount}
          sublabel={`${localVerifiedCount} local protocol-verified`}
          icon={<CheckCircle2 className="h-4 w-4" />}
          tone="success"
        />
        <MetricTile
          label="Pending / Failed"
          value={pendingOrFailed}
          sublabel="Never CONNECTED without external traffic"
          icon={<ShieldAlert className="h-4 w-4" />}
          tone={pendingOrFailed > 0 ? "warning" : "neutral"}
        />
        <MetricTile
          label="Remote MCP Endpoint"
          value="Streamable HTTP"
          sublabel={`${apiBase}/mcp`}
          icon={<Plug className="h-4 w-4" />}
          tone="neutral"
        />
      </div>

      {issuedSecretOnce && (
        <Card className="mb-5 border-[#15803D]/35 bg-[#F0FDF4] p-4 text-xs dark:bg-[#15803D]/15">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="font-semibold text-[#15803D] dark:text-[#4ade80]">
                One-Time Agent Credential Issued (Copy Now — Never Shown Again)
              </p>
              <code className="mt-1 block font-mono text-foreground">{issuedSecretOnce}</code>
            </div>
            <div className="flex items-center gap-2">
              <CopyButton value={issuedSecretOnce} label="Copy Credential" />
              <Button size="sm" variant="ghost" onClick={() => setIssuedSecretOnce(null)}>
                Dismiss
              </Button>
            </div>
          </div>
        </Card>
      )}

      {/* Guided Connection Wizard */}
      {wizardOpen && selectedPlatform && (
        <Card className="mb-6 border-[#C62828]/40 p-5">
          <SectionHeader
            title={`Connect ${selectedPlatform.name}`}
            description={`Map organization '${activeOrg?.name || "Active Tenant"}' and an ExternalAgent identity with explicit tool permissions`}
            className="-mx-5 -mt-5 mb-4 px-5"
            actions={
              <Button size="sm" variant="ghost" onClick={() => setWizardOpen(false)}>
                Cancel
              </Button>
            }
          />
          <div className="grid gap-4 text-xs md:grid-cols-2">
            <div className="space-y-3">
              <div>
                <label className="mb-1 block font-medium text-foreground">Connection Display Name</label>
                <input
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground"
                />
              </div>
              <div>
                <label className="mb-1 block font-medium text-foreground">Connection Method</label>
                <select
                  aria-label="Connection Method"
                  value={connectionMethod}
                  onChange={(e) => setConnectionMethod(e.target.value)}
                  className="h-9 w-full rounded-md border border-border bg-surface-subtle px-2.5 text-foreground"
                >
                  {selectedPlatform.connection_methods.map((m) => (
                    <option key={m} value={m}>
                      {METHOD_LABELS[m] || m}
                    </option>
                  ))}
                </select>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block font-medium text-foreground">Authentication Mode</label>
                  <select
                    aria-label="Authentication Mode"
                    value={authMode}
                    onChange={(e) => setAuthMode(e.target.value)}
                    className="h-9 w-full rounded-md border border-border bg-surface-subtle px-2.5 text-foreground"
                  >
                    {selectedPlatform.auth_modes.map((am) => (
                      <option key={am} value={am}>
                        {am}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="mb-1 block font-medium text-foreground">Bound Agent Identity</label>
                  <select
                    aria-label="Bound Agent Identity"
                    value={boundAgentId}
                    onChange={(e) => setBoundAgentId(e.target.value)}
                    className="h-9 w-full rounded-md border border-border bg-surface-subtle px-2.5 text-foreground"
                  >
                    <option value="">Provision New Dedicated Agent + Key</option>
                    {(agentsQuery.data?.items || [])
                      .filter((a) => a.status === "ACTIVE")
                      .map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.agent_code} — {a.name}
                        </option>
                      ))}
                  </select>
                </div>
              </div>
            </div>

            <div className="space-y-3">
              <p className="font-medium text-foreground">
                Least-Privilege Tool Permissions (enforced in MCP `tools/list` &amp; `tools/call`)
              </p>
              <div className="flex flex-wrap gap-1.5">
                {TOOL_SURFACES.map((tool) => {
                  const selected = allowedTools.includes(tool);
                  return (
                    <button
                      key={tool}
                      type="button"
                      onClick={() => toggleTool(allowedTools, tool, setAllowedTools)}
                      className={`rounded-md border px-2.5 py-1 font-mono text-[11px] ${
                        selected
                          ? "border-[#C62828] bg-[#C62828]/12 font-semibold text-[#C62828] dark:text-[#fca5a5]"
                          : "border-border bg-surface-subtle text-muted"
                      }`}
                    >
                      {selected ? "✓ " : ""}
                      {tool}
                    </button>
                  );
                })}
              </div>
              <div className="rounded-md border border-border bg-surface-subtle p-3 text-[11px] text-muted">
                <p className="font-semibold text-foreground">{selectedPlatform.support_label}</p>
                <p className="mt-1">{selectedPlatform.limitations}</p>
              </div>
              <div className="flex justify-end pt-2">
                <Button
                  loading={createMutation.isPending}
                  onClick={() => createMutation.mutate()}
                >
                  <Plug className="h-3.5 w-3.5" />
                  Create Connector &amp; Proceed to Verification
                </Button>
              </div>
            </div>
          </div>
        </Card>
      )}

      <PageTabs
        active={tab}
        onChange={setTab}
        tabs={[
          { key: "platforms", label: "Available AI Platforms", badge: catalogQuery.data?.total ?? 0, icon: Blocks },
          { key: "connections", label: "Configured Connectors & Health", badge: connections.length, icon: Link2 },
          { key: "activity", label: "Integration Activity", icon: Activity },
        ]}
      />

      {/* TAB 1: Available AI Platforms */}
      {tab === "platforms" && (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {(catalogQuery.data?.items || []).map((p) => (
            <Card key={p.slug} className="flex flex-col justify-between p-5">
              <div className="space-y-2.5">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h2 className="text-sm font-semibold text-foreground">{p.name}</h2>
                    <p className="text-[11px] text-muted">{p.category}</p>
                  </div>
                  <span
                    className={`shrink-0 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                      p.verification_status === "VERIFIED"
                        ? "border-[#15803D]/30 bg-[#15803D]/10 text-[#15803D] dark:text-[#4ade80]"
                        : p.verification_status === "PARTIALLY_VERIFIED"
                          ? "border-[#D97706]/35 bg-[#D97706]/10 text-[#D97706] dark:text-[#fbbf24]"
                          : p.verification_status === "EXPERIMENTAL"
                            ? "border-[#2563EB]/30 bg-[#2563EB]/10 text-[#2563EB] dark:text-[#60a5fa]"
                            : "border-[#DC2626]/30 bg-[#DC2626]/10 text-[#DC2626] dark:text-[#f87171]"
                    }`}
                  >
                    {p.verification_status.replace(/_/g, " ")}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-muted">{p.summary}</p>
                <div className="rounded-md border border-border bg-surface-subtle p-2.5 text-[11px]">
                  <p className="font-semibold text-foreground">{p.verification_label || p.support_label}</p>
                  <p className="mt-1 text-muted">{p.limitations}</p>
                </div>
                <div className="flex flex-wrap gap-1">
                  {p.connection_methods.map((m) => (
                    <span
                      key={m}
                      className="rounded border border-border bg-surface-subtle px-2 py-0.5 font-mono text-[10px] text-muted"
                    >
                      {m}
                    </span>
                  ))}
                </div>
              </div>

              <div className="mt-4 flex items-center justify-between border-t border-border pt-3">
                {p.official_docs_url.startsWith("/") ? (
                  <Link
                    href={p.official_docs_url}
                    className="text-xs font-medium text-muted hover:text-foreground"
                  >
                    Adapter Docs →
                  </Link>
                ) : (
                  <span className="font-mono text-[10px] text-subtle">External Docs Spec</span>
                )}
                {p.verification_status === "UNSUPPORTED" ? (
                  <Button size="sm" variant="secondary" disabled>
                    Unsupported Surface
                  </Button>
                ) : (
                  <Button size="sm" onClick={() => openWizardForPlatform(p)}>
                    <Plug className="h-3.5 w-3.5" />
                    Connect
                  </Button>
                )}
              </div>
            </Card>
          ))}
        </div>
      )}

      {/* TAB 2: Configured Connectors, Test Probe, Permissions, Manifest Export, Disconnect/Revoke */}
      {tab === "connections" && (
        <div className="grid gap-5 lg:grid-cols-12">
          <div className="space-y-3 lg:col-span-5">
            {connections.length ? (
              connections.map((c) => {
                const isSelected = selectedConn?.id === c.id;
                return (
                  <button
                    key={c.id}
                    type="button"
                    className="w-full text-left"
                    onClick={() => {
                      setActiveConnId(c.id);
                      setPermToolsDraft(c.allowed_tools || []);
                    }}
                  >
                    <Card
                      className={`p-4 transition-colors ${
                        isSelected ? "border-[#C62828] bg-[#FEF2F2]/40 dark:bg-[#C62828]/10" : "hover:border-border-strong"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <p className="text-xs font-semibold text-foreground">{c.display_name}</p>
                          <p className="mt-0.5 font-mono text-[11px] text-muted">
                            {c.platform_name} · {c.agent_code || "—"} ({c.connection_method})
                          </p>
                        </div>
                        <DecisionBadge
                          decision={
                            c.status === "CONNECTED"
                              ? "ALLOW"
                              : c.status === "REVOKED" || c.status === "TEST_FAILED"
                                ? "BLOCK"
                                : "REQUIRE_APPROVAL"
                          }
                        />
                      </div>
                      <p className="mt-2 text-[11px] text-muted">
                        Status: <strong className="text-foreground">{c.status}</strong> ·{" "}
                        {c.last_test_summary || "Pending verification"}
                      </p>
                    </Card>
                  </button>
                );
              })
            ) : (
              <Card className="p-6 text-center text-xs text-muted">
                No AI platform connectors configured yet. Switch to{" "}
                <strong>Available AI Platforms</strong> to connect Claude, ChatGPT, Gemini, Copilot, Mistral, or an SDK agent.
              </Card>
            )}
          </div>

          <div className="space-y-5 lg:col-span-7">
            {selectedConn ? (
              <>
                <Card>
                  <SectionHeader
                    title={selectedConn.display_name}
                    description={`Bound to ${selectedConn.agent_code} · Auth: ${selectedConn.auth_mode} · Prefix: ${selectedConn.api_key_prefix || "—"}`}
                    actions={
                      <div className="flex flex-wrap gap-2">
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={selectedConn.status === "REVOKED"}
                          loading={disconnectMutation.isPending}
                          onClick={() => disconnectMutation.mutate(selectedConn.id)}
                        >
                          <Unplug className="h-3.5 w-3.5" />
                          Disconnect
                        </Button>
                        <Button
                          size="sm"
                          variant="danger"
                          disabled={selectedConn.status === "REVOKED"}
                          onClick={() => setConfirmRevokeId(selectedConn.id)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Revoke
                        </Button>
                      </div>
                    }
                  />
                  <div className="space-y-4 p-5 text-xs">
                    {/* Phase 5 Status, Auth, Org, Policy & External Verification Telemetry */}
                    <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                      <div className="rounded-md border border-border bg-surface-subtle p-2.5">
                        <p className="text-[10px] font-semibold uppercase tracking-wide text-muted">
                          Connection &amp; External Status
                        </p>
                        <p className="mt-1 font-mono font-semibold text-foreground">
                          {selectedConn.status}
                        </p>
                        <p className="mt-0.5 text-[11px] text-muted">
                          {selectedConn.external_telemetry?.tool_call_observed
                            ? `External calls: ${selectedConn.external_telemetry.external_call_count} (${selectedConn.external_telemetry.client_name || "HTTP Client"})`
                            : selectedConn.external_telemetry?.handshake_observed
                              ? `Handshake observed (${selectedConn.external_telemetry.client_name || "HTTP Client"}); awaiting tool call`
                              : "No external HTTP call observed yet"}
                        </p>
                      </div>

                      <div className="rounded-md border border-border bg-surface-subtle p-2.5">
                        <p className="text-[10px] font-semibold uppercase tracking-wide text-muted">
                          Authentication Status
                        </p>
                        <p className="mt-1 font-mono font-semibold text-foreground">
                          {selectedConn.auth_status} · {selectedConn.auth_mode}
                        </p>
                        <p className="mt-0.5 text-[11px] text-muted">
                          Prefix: <code>{selectedConn.api_key_prefix || "—"}</code>
                          {selectedConn.key_expires_at
                            ? ` · Exp ${new Date(selectedConn.key_expires_at).toLocaleDateString()}`
                            : " · Non-expiring"}
                        </p>
                      </div>

                      <div className="rounded-md border border-border bg-surface-subtle p-2.5">
                        <p className="text-[10px] font-semibold uppercase tracking-wide text-muted">
                          Supported Protocol
                        </p>
                        <p className="mt-1 font-mono font-semibold text-foreground">
                          {selectedConn.supported_protocol}
                        </p>
                        <p className="mt-0.5 text-[11px] text-muted">
                          Negotiated: {selectedConn.external_telemetry?.last_protocol_version || "2025-03-26 .. 2026-07-28"}
                        </p>
                      </div>

                      <div className="rounded-md border border-border bg-surface-subtle p-2.5">
                        <p className="text-[10px] font-semibold uppercase tracking-wide text-muted">
                          Organization &amp; Agent Mapping
                        </p>
                        <p className="mt-1 font-semibold text-foreground">
                          {selectedConn.organization_name || "Active Tenant"}
                        </p>
                        <p className="mt-0.5 font-mono text-[11px] text-muted">
                          {selectedConn.agent_code} ({selectedConn.agent_status})
                        </p>
                      </div>

                      <div className="rounded-md border border-border bg-surface-subtle p-2.5">
                        <p className="text-[10px] font-semibold uppercase tracking-wide text-muted">
                          Active Security Policy
                        </p>
                        <p className="mt-1 font-semibold text-foreground">
                          {selectedConn.policy_status?.name || "Default Zero-Trust"}
                        </p>
                        <p className="mt-0.5 font-mono text-[11px] text-muted">
                          {selectedConn.policy_status
                            ? `v${selectedConn.policy_status.version} · ${selectedConn.policy_status.enforcement_mode}`
                            : "Enforced via SecurityGateway"}
                        </p>
                      </div>

                      <div className="rounded-md border border-border bg-surface-subtle p-2.5">
                        <p className="text-[10px] font-semibold uppercase tracking-wide text-muted">
                          Last Verification Probe
                        </p>
                        <p className="mt-1 font-semibold text-foreground">
                          {selectedConn.last_test_ok ? "Passed" : "Pending / Failed"}
                        </p>
                        <p className="mt-0.5 font-mono text-[11px] text-muted">
                          {selectedConn.last_tested_at
                            ? new Date(selectedConn.last_tested_at).toLocaleString()
                            : "Never tested"}
                        </p>
                      </div>
                    </div>

                    {/* Available Permitted MCP Tools */}
                    {selectedConn.permitted_tools_detail?.length > 0 && (
                      <div className="rounded-lg border border-border bg-surface-subtle p-3">
                        <p className="mb-2 font-semibold text-foreground">
                          Permitted MCP Operations ({selectedConn.permitted_tools_detail.length} discoverable under active policy)
                        </p>
                        <div className="flex flex-wrap gap-1.5">
                          {selectedConn.permitted_tools_detail.map((t) => (
                            <span
                              key={t.mcp_name}
                              className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                                t.destructive
                                  ? "border-[#D97706]/40 bg-[#D97706]/10 text-[#B45309] dark:text-[#fbbf24]"
                                  : "border-border bg-surface text-foreground"
                              }`}
                            >
                              {t.mcp_name} {t.destructive ? "(approval/strict)" : "(read-safe)"}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Live Connection Verification Test */}
                    <div className="rounded-lg border border-border bg-surface-subtle p-3.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-foreground">
                          Real MCP &amp; Policy Connection Test
                        </span>
                        <span className="font-mono text-[11px] text-muted">
                          {selectedConn.last_tested_at
                            ? `Last tested ${new Date(selectedConn.last_tested_at).toLocaleString()}`
                            : "Never tested"}
                        </span>
                      </div>
                      <p className="mt-1 text-muted">
                        Tests live MCP `initialize` + `tools/list` + active SecurityPolicy verification.
                        Optionally paste your agent key below to verify credential hash matching too.
                      </p>
                      <div className="mt-3 flex flex-wrap gap-2">
                        <input
                          type="password"
                          placeholder="Optional agent API key to verify hash..."
                          value={testApiKeyInput}
                          onChange={(e) => setTestApiKeyInput(e.target.value)}
                          className="h-8 flex-1 rounded-md border border-border bg-surface px-2.5 font-mono text-foreground"
                        />
                        <Button
                          size="sm"
                          loading={testMutation.isPending}
                          onClick={() => testMutation.mutate(selectedConn.id)}
                        >
                          <Play className="h-3.5 w-3.5" />
                          Run Live Connection Test
                        </Button>
                      </div>
                    </div>

                    {/* Tool Permission Editor */}
                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-foreground">
                          Allowed Tool Surfaces (synced to MCP `tools/list`)
                        </span>
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={selectedConn.status === "REVOKED"}
                          loading={updateToolsMutation.isPending}
                          onClick={() =>
                            updateToolsMutation.mutate({
                              id: selectedConn.id,
                              tools: permToolsDraft.length ? permToolsDraft : selectedConn.allowed_tools,
                            })
                          }
                        >
                          <Sliders className="h-3.5 w-3.5" />
                          Save Tool Permissions
                        </Button>
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {TOOL_SURFACES.map((tool) => {
                          const list = permToolsDraft.length ? permToolsDraft : selectedConn.allowed_tools;
                          const active = list.includes(tool);
                          return (
                            <button
                              key={tool}
                              type="button"
                              onClick={() => toggleTool(list, tool, setPermToolsDraft)}
                              className={`rounded-md border px-2.5 py-1 font-mono text-[11px] ${
                                active
                                  ? "border-[#C62828] bg-[#C62828]/12 font-semibold text-[#C62828] dark:text-[#fca5a5]"
                                  : "border-border bg-surface-subtle text-muted"
                              }`}
                            >
                              {active ? "✓ " : ""}
                              {tool}
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Export Manifest */}
                    <div className="space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-foreground">
                          Generated Connection Manifest (Secrets Never Embedded)
                        </span>
                        <div className="flex items-center gap-1.5">
                          {(["auto", "mcp", "openapi", "gemini", "sdk"] as const).map((fmt) => (
                            <button
                              key={fmt}
                              type="button"
                              onClick={() => setExportFormat(fmt)}
                              className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                                exportFormat === fmt
                                  ? "border-[#C62828] bg-[#C62828] text-white"
                                  : "border-border bg-surface-subtle text-muted"
                              }`}
                            >
                              {fmt}
                            </button>
                          ))}
                          {exportQuery.data && (
                            <CopyButton
                              value={JSON.stringify(exportQuery.data, null, 2)}
                              label="Copy JSON"
                            />
                          )}
                        </div>
                      </div>
                      <pre className="max-h-60 overflow-auto rounded-lg border border-border bg-[#171717] p-3.5 font-mono text-[11px] text-neutral-100">
                        {exportQuery.data
                          ? JSON.stringify(exportQuery.data, null, 2)
                          : "Loading connector configuration..."}
                      </pre>
                    </div>
                  </div>
                </Card>
              </>
            ) : (
              <Card className="p-8 text-center text-xs text-muted">
                Select a configured connector on the left to test connectivity, adjust permitted tools, or export its MCP/OpenAPI manifest.
              </Card>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: Integration Activity */}
      {tab === "activity" && (
        <div className="space-y-4">
          {selectedConn ? (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="text-muted">
                  Showing gateway tool activity for{" "}
                  <strong className="text-foreground">{selectedConn.display_name}</strong> (
                  <code>{selectedConn.agent_code}</code>)
                </span>
                <Button size="sm" variant="secondary" onClick={() => activityQuery.refetch()}>
                  <RefreshCw className="h-3.5 w-3.5" />
                  Refresh Activity
                </Button>
              </div>
              <DataTable
                rows={activityQuery.data?.tool_calls || []}
                columns={activityColumns}
                rowKey={(r) => r.id}
                loading={activityQuery.isLoading}
                pageSize={12}
                emptyTitle="No connector tool invocations yet"
                emptyDescription="Tool calls executed via Remote MCP, REST Gateway, or SDK for this connector will appear here."
              />
              {(activityQuery.data?.security_events?.length || 0) > 0 && (
                <Card className="p-4">
                  <p className="mb-2 text-xs font-semibold text-foreground">
                    Connector Security Events ({activityQuery.data?.security_events.length})
                  </p>
                  <div className="space-y-1.5 text-xs">
                    {activityQuery.data?.security_events.slice(0, 8).map((ev) => (
                      <div
                        key={ev.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-surface-subtle px-3 py-2"
                      >
                        <div>
                          <span className="font-mono text-[11px] font-semibold text-foreground">
                            {ev.title}
                          </span>
                          <p className="text-[11px] text-muted">{ev.summary}</p>
                        </div>
                        <DecisionBadge decision={ev.decision || ev.severity} />
                      </div>
                    ))}
                  </div>
                </Card>
              )}
            </>
          ) : (
            <Card className="p-8 text-center text-xs text-muted">
              Create or select a platform connector first to inspect its gateway invocation telemetry.
            </Card>
          )}
        </div>
      )}

      <ConfirmDialog
        open={Boolean(confirmRevokeId)}
        title="Revoke Connector & Agent Credentials?"
        description="This permanently revokes the bound ExternalAgent API key and short-lived tokens across MCP, OpenAPI, and REST Gateway v2."
        confirmLabel="Revoke Permanently"
        loading={revokeMutation.isPending}
        onCancel={() => setConfirmRevokeId(null)}
        onConfirm={() => confirmRevokeId && revokeMutation.mutate(confirmRevokeId)}
      />
    </AppShell>
  );
}
