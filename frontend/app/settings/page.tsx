"use client";

import React, { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  Bell,
  FileText,
  KeyRound,
  Lock,
  MonitorSmartphone,
  RefreshCw,
  Save,
  ShieldCheck,
  Sliders,
  Upload,
  User as UserIcon,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  MetricTile,
  SectionHeader,
  TrustBadge,
} from "@/components/ui/primitives";
import {
  AccessDeniedState,
  DataColumn,
  DataTable,
  ErrorState,
  PageTabs,
  hasUserPermission,
  readStoredUser,
} from "@/components/soc";
import {
  apiFetch,
  getApiBase,
  getAuthToken,
  pingBackendHealth,
  setApiBaseOverride,
  setAuthSession,
} from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { NotificationPreferences, User, UserSessionItem } from "@/types";

type SettingsTab = "system" | "account" | "sessions" | "notifications";

interface LLMConfig {
  provider: string;
  model_name: string;
  base_url: string;
  temperature: number;
  timeout_seconds: number;
  enable_llm_injection_classifier: boolean;
  enable_semantic_similarity: boolean;
  api_key_configured: boolean;
}

interface HealthData {
  api_status: string;
  database_status: string;
  database_backend: string;
  gateway_fail_closed: boolean;
  ai_threat_detection_enabled?: boolean;
  llm_health: {
    provider: string;
    status: string;
    note?: string;
  };
  environment: {
    app_name: string;
    app_env: string;
    python_version: string;
    rate_limit_per_minute: number;
  };
}

export default function SettingsPage() {
  const { toast } = useToast();
  const [tab, setTab] = useState<SettingsTab>("system");
  const [user, setUser] = useState<User | null>(null);

  const [provider, setProvider] = useState("local_deterministic");
  const [modelName, setModelName] = useState("agentshield-deterministic-v1");
  const [baseUrl, setBaseUrl] = useState("http://localhost:11434/v1");
  const [timeoutSeconds, setTimeoutSeconds] = useState(20);
  const [enableLlmClassifier, setEnableLlmClassifier] = useState(true);
  const [enableSemantic, setEnableSemantic] = useState(true);
  const [apiUrlInput, setApiUrlInput] = useState("");
  const [pingResult, setPingResult] = useState<{
    healthy: boolean;
    latencyMs: number;
    error?: string;
  } | null>(null);

  const [fullName, setFullName] = useState("");
  const [department, setDepartment] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [reauthPassword, setReauthPassword] = useState("");

  const [prefs, setPrefs] = useState<NotificationPreferences>({
    notify_critical_blocks: true,
    notify_pending_approvals: true,
    notify_agent_revoked: true,
    notify_connector_errors: true,
    digest_frequency: "realtime",
  });
  const [uploadMsg, setUploadMsg] = useState<string | null>(null);

  useEffect(() => {
    const u = readStoredUser();
    setUser(u);
    if (u) {
      setFullName(u.full_name);
      setDepartment(u.department || "Security Operations");
    }
    setApiUrlInput(getApiBase());
  }, []);

  const canManageSettings = hasUserPermission(user, "can_manage_settings");

  const llmQuery = useQuery<LLMConfig>({
    queryKey: ["settings-llm"],
    queryFn: () => apiFetch("/api/settings/llm"),
  });

  const healthQuery = useQuery<HealthData>({
    queryKey: ["settings-health"],
    queryFn: () => apiFetch("/api/settings/health"),
  });

  const sessionsQuery = useQuery<{ items: UserSessionItem[] }>({
    queryKey: ["auth-sessions"],
    queryFn: () => apiFetch("/api/auth/sessions"),
  });

  const prefsQuery = useQuery<NotificationPreferences>({
    queryKey: ["settings-notif-prefs"],
    queryFn: () => apiFetch("/api/v3/notifications/preferences"),
  });

  const docsQuery = useQuery<{
    items: Array<{
      id: string;
      filename: string;
      trust_level: string;
      sensitivity_level: string;
    }>;
  }>({
    queryKey: ["settings-docs"],
    queryFn: () => apiFetch("/api/settings/documents"),
  });

  useEffect(() => {
    if (llmQuery.data) {
      setProvider(llmQuery.data.provider);
      setModelName(llmQuery.data.model_name);
      setBaseUrl(llmQuery.data.base_url);
      setTimeoutSeconds(llmQuery.data.timeout_seconds);
      setEnableLlmClassifier(llmQuery.data.enable_llm_injection_classifier);
      setEnableSemantic(llmQuery.data.enable_semantic_similarity);
    }
  }, [llmQuery.data]);

  useEffect(() => {
    if (prefsQuery.data) setPrefs(prefsQuery.data);
  }, [prefsQuery.data]);

  const saveLlmMutation = useMutation({
    mutationFn: () =>
      apiFetch("/api/settings/llm", {
        method: "PUT",
        body: JSON.stringify({
          provider,
          model_name: modelName,
          base_url: baseUrl,
          temperature: 0.1,
          timeout_seconds: timeoutSeconds,
          enable_llm_injection_classifier: enableLlmClassifier,
          enable_semantic_similarity: enableSemantic,
        }),
      }),
    onSuccess: () => {
      toast({ title: "LLM settings updated", kind: "success" });
      llmQuery.refetch();
      healthQuery.refetch();
    },
    onError: (err) => {
      toast({ title: "Update denied", description: (err as Error).message, kind: "error" });
    },
  });

  const updateProfileMutation = useMutation({
    mutationFn: () =>
      apiFetch<User>("/api/auth/me", {
        method: "PUT",
        body: JSON.stringify({ full_name: fullName, department }),
      }),
    onSuccess: (updated) => {
      const tok = getAuthToken();
      if (tok) setAuthSession(tok, updated);
      setUser(updated);
      window.dispatchEvent(new Event("agentshield-session-updated"));
      toast({ title: "Profile updated", kind: "success" });
    },
    onError: (err) => {
      toast({ title: "Profile update failed", description: (err as Error).message, kind: "error" });
    },
  });

  const changePasswordMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ access_token: string; message: string }>("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
      }),
    onSuccess: (res) => {
      if (res.access_token && user) setAuthSession(res.access_token, user);
      setCurrentPassword("");
      setNewPassword("");
      sessionsQuery.refetch();
      toast({
        title: "Password rotated",
        description: "Other active sessions were invalidated.",
        kind: "success",
      });
    },
    onError: (err) => {
      toast({ title: "Password change failed", description: (err as Error).message, kind: "error" });
    },
  });

  const reauthMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ status: string; reauth_at: string; access_token: string }>("/api/auth/reauthenticate", {
        method: "POST",
        body: JSON.stringify({ password: reauthPassword }),
      }),
    onSuccess: (res) => {
      if (res.access_token && user) setAuthSession(res.access_token, user);
      setReauthPassword("");
      toast({
        title: "Privileged session verified",
        description: "Fresh reauthentication claim stored in active session.",
        kind: "success",
      });
    },
    onError: (err) => {
      toast({ title: "Reauthentication failed", description: (err as Error).message, kind: "error" });
    },
  });

  const revokeSessionMutation = useMutation({
    mutationFn: (sessionId: string) =>
      apiFetch(`/api/auth/sessions/${sessionId}/revoke`, { method: "POST" }),
    onSuccess: () => {
      toast({ title: "Session revoked", kind: "success" });
      sessionsQuery.refetch();
    },
    onError: (err) => {
      toast({ title: "Revoke failed", description: (err as Error).message, kind: "error" });
    },
  });

  const revokeAllMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ revoked_count: number }>("/api/auth/sessions/revoke-all", { method: "POST" }),
    onSuccess: (res) => {
      toast({
        title: `Revoked ${res.revoked_count} active sessions`,
        description: "Re-login may be required on other devices.",
        kind: "success",
      });
      sessionsQuery.refetch();
    },
    onError: (err) => {
      toast({
        title: "Privileged action requires reauthentication",
        description: (err as Error).message,
        kind: "error",
      });
    },
  });

  const savePrefsMutation = useMutation({
    mutationFn: () =>
      apiFetch("/api/v3/notifications/preferences", {
        method: "PUT",
        body: JSON.stringify(prefs),
      }),
    onSuccess: () => {
      toast({ title: "Notification preferences saved", kind: "success" });
    },
    onError: (err) => {
      toast({ title: "Save failed", description: (err as Error).message, kind: "error" });
    },
  });

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const form = new FormData();
    form.append("file", file);
    try {
      const token = getAuthToken();
      const res = await fetch(`${getApiBase()}/api/settings/documents/upload`, {
        method: "POST",
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        body: form,
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.detail || "Upload failed");
      setUploadMsg(
        `Uploaded "${json.filename}" quarantined as ${json.trust_level} (${json.source_type}).`
      );
      docsQuery.refetch();
    } catch (err) {
      setUploadMsg((err as Error).message);
    }
  };

  const sessionColumns: Array<DataColumn<UserSessionItem>> = [
    {
      key: "id",
      header: "Session",
      render: (s) => (
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs text-foreground">{s.id.slice(0, 12)}…</span>
          {s.is_current && (
            <span className="rounded bg-[#C62828] px-1.5 py-0.5 text-[10px] font-bold uppercase text-white">
              Current
            </span>
          )}
        </div>
      ),
    },
    {
      key: "ip",
      header: "IP & Client",
      render: (s) => (
        <div>
          <p className="font-mono text-xs text-foreground">{s.ip_address || "127.0.0.1"}</p>
          <p className="max-w-xs truncate text-[10px] text-muted">{s.user_agent || "Browser Client"}</p>
        </div>
      ),
    },
    {
      key: "status",
      header: "State",
      render: (s) => (
        <div>
          <DecisionBadge decision={s.is_revoked ? "REVOKED" : "ACTIVE"} />
          {s.revoked_reason && (
            <p className="mt-0.5 font-mono text-[10px] text-subtle">{s.revoked_reason}</p>
          )}
        </div>
      ),
    },
    {
      key: "last_seen",
      header: "Last Activity",
      render: (s) => (
        <span className="font-mono text-[11px] text-muted">
          {s.last_seen_at ? new Date(s.last_seen_at).toLocaleString() : "—"}
        </span>
      ),
    },
    {
      key: "action",
      header: "Action",
      align: "right",
      render: (s) =>
        !s.is_revoked ? (
          <Button
            size="sm"
            variant="secondary"
            loading={revokeSessionMutation.isPending}
            onClick={() => revokeSessionMutation.mutate(s.id)}
          >
            Revoke
          </Button>
        ) : (
          <span className="text-[11px] text-subtle">Closed</span>
        ),
    },
  ];

  const activeSessionsCount = (sessionsQuery.data?.items || []).filter((s) => !s.is_revoked).length;

  return (
    <AppShell
      title="Settings"
      subtitle="Runtime LLM configuration, zero-trust user sessions, reauthentication, notification rules, and untrusted file sandbox"
    >
      {healthQuery.isError && (
        <div className="mb-5">
          <ErrorState
            message={(healthQuery.error as Error)?.message || "Could not load runtime health."}
            onRetry={() => healthQuery.refetch()}
          />
        </div>
      )}

      <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Gateway Posture"
          value={healthQuery.data?.gateway_fail_closed ? "FAIL_CLOSED" : "CHECK"}
          sublabel={`DB: ${healthQuery.data?.database_backend || "—"} (${healthQuery.data?.database_status || "—"})`}
          icon={<ShieldCheck className="h-4 w-4" />}
          tone="success"
        />
        <MetricTile
          label="LLM Provider"
          value={llmQuery.data?.provider || "—"}
          sublabel={llmQuery.data?.model_name}
          icon={<Sliders className="h-4 w-4" />}
          tone="primary"
        />
        <MetricTile
          label="Active Sessions"
          value={activeSessionsCount}
          sublabel={`${sessionsQuery.data?.items?.length ?? 0} total tracked`}
          icon={<MonitorSmartphone className="h-4 w-4" />}
          tone="neutral"
        />
        <MetricTile
          label="AI Threat Layer"
          value={healthQuery.data?.ai_threat_detection_enabled === false ? "DETERMINISTIC" : "HYBRID"}
          sublabel="Deterministic blocks cannot be overridden"
          icon={<Lock className="h-4 w-4" />}
          tone="warning"
        />
      </div>

      <PageTabs
        active={tab}
        onChange={setTab}
        tabs={[
          { key: "system", label: "System & LLM Config", icon: Sliders },
          { key: "account", label: "Account & Security", icon: UserIcon },
          { key: "sessions", label: "Active Sessions", badge: activeSessionsCount, icon: MonitorSmartphone },
          { key: "notifications", label: "Notifications & Corpus", icon: Bell },
        ]}
      />

      {tab === "system" && (
        <div className="space-y-5">
          {!canManageSettings && (
            <AccessDeniedState
              permission="can_manage_settings"
              feature="Modifying LLM provider settings is restricted to administrators."
            />
          )}

          <div className="grid gap-5 lg:grid-cols-2">
            <Card>
              <SectionHeader
                title="LLM Provider Configuration"
                description="Runtime planner and optional LLM prompt-injection classifier"
                actions={
                  <Button
                    size="sm"
                    disabled={!canManageSettings}
                    loading={saveLlmMutation.isPending}
                    onClick={() => saveLlmMutation.mutate()}
                  >
                    <Save className="h-3.5 w-3.5" />
                    Save Settings
                  </Button>
                }
              />
              <div className="space-y-4 p-5 text-xs">
                <div>
                  <label className="mb-1 block font-medium text-foreground">Provider Mode</label>
                  <select
                    disabled={!canManageSettings}
                    value={provider}
                    onChange={(e) => setProvider(e.target.value)}
                    className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground disabled:opacity-60"
                  >
                    <option value="local_deterministic">
                      Local Deterministic (Zero-Credential Demo)
                    </option>
                    <option value="ollama">Ollama Local Models</option>
                    <option value="openai_compatible">
                      OpenAI-Compatible API (Key via .env)
                    </option>
                  </select>
                </div>

                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block font-medium text-foreground">Model Name</label>
                    <input
                      disabled={!canManageSettings}
                      type="text"
                      value={modelName}
                      onChange={(e) => setModelName(e.target.value)}
                      className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground disabled:opacity-60"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block font-medium text-foreground">Timeout (seconds)</label>
                    <input
                      disabled={!canManageSettings}
                      type="number"
                      value={timeoutSeconds}
                      onChange={(e) => setTimeoutSeconds(Number(e.target.value))}
                      className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground disabled:opacity-60"
                    />
                  </div>
                </div>

                <div>
                  <label className="mb-1 block font-medium text-foreground">Base URL</label>
                  <input
                    disabled={!canManageSettings}
                    type="text"
                    value={baseUrl}
                    onChange={(e) => setBaseUrl(e.target.value)}
                    className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 font-mono text-foreground disabled:opacity-60"
                  />
                </div>

                <div className="flex flex-wrap gap-4 pt-1">
                  <label className="flex items-center gap-2 text-foreground">
                    <input
                      disabled={!canManageSettings}
                      type="checkbox"
                      checked={enableSemantic}
                      onChange={(e) => setEnableSemantic(e.target.checked)}
                      className="h-4 w-4 accent-[#C62828]"
                    />
                    Enable Semantic Similarity Detector
                  </label>
                  <label className="flex items-center gap-2 text-foreground">
                    <input
                      disabled={!canManageSettings}
                      type="checkbox"
                      checked={enableLlmClassifier}
                      onChange={(e) => setEnableLlmClassifier(e.target.checked)}
                      className="h-4 w-4 accent-[#C62828]"
                    />
                    Enable LLM Injection Classifier
                  </label>
                </div>
              </div>
            </Card>

            <Card>
              <SectionHeader
                title="API Health & Runtime Environment"
                description="Backend database, fail-closed posture, and external integration credentials"
              />
              <div className="p-5">
                {healthQuery.data ? (
                  <div className="divide-y divide-border text-xs">
                    <div className="flex items-center justify-between py-2.5">
                      <span className="text-muted">FastAPI Gateway</span>
                      <DecisionBadge decision={healthQuery.data.api_status} />
                    </div>
                    <div className="flex items-center justify-between py-2.5">
                      <span className="text-muted">Database Backend</span>
                      <span className="font-mono text-foreground">
                        {healthQuery.data.database_backend} ({healthQuery.data.database_status})
                      </span>
                    </div>
                    <div className="flex items-center justify-between py-2.5">
                      <span className="text-muted">LLM Provider Health</span>
                      <span className="font-mono text-foreground">
                        {healthQuery.data.llm_health.status} ({healthQuery.data.llm_health.provider})
                      </span>
                    </div>
                    <div className="flex items-center justify-between py-2.5">
                      <span className="text-muted">Fail-Closed Enforcement</span>
                      <DecisionBadge
                        decision={healthQuery.data.gateway_fail_closed ? "ACTIVE" : "DISABLED"}
                      />
                    </div>
                    <div className="flex items-center justify-between py-2.5">
                      <span className="text-muted">AI Threat Detection Layer</span>
                      <DecisionBadge
                        decision={
                          healthQuery.data.ai_threat_detection_enabled === false
                            ? "DETERMINISTIC_ONLY"
                            : "HYBRID_ACTIVE"
                        }
                      />
                    </div>
                    <div className="flex items-center justify-between py-2.5">
                      <span className="text-muted">Python Runtime</span>
                      <span className="font-mono text-foreground">
                        {healthQuery.data.environment.python_version}
                      </span>
                    </div>
                  </div>
                ) : (
                  <p className="text-xs text-muted">Checking system health...</p>
                )}
              </div>
            </Card>
          </div>

          <Card>
            <SectionHeader
              title="Backend API Connectivity Routing"
              description="Override runtime backend API endpoint (localhost / LAN / staging)"
            />
            <div className="space-y-3 p-5 text-xs">
              <div className="flex flex-wrap gap-2">
                <input
                  type="url"
                  value={apiUrlInput}
                  onChange={(e) => setApiUrlInput(e.target.value)}
                  placeholder="http://localhost:8000"
                  className="h-9 flex-1 rounded-md border border-border bg-surface-subtle px-3 font-mono text-foreground"
                />
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    setApiBaseOverride(apiUrlInput);
                    pingBackendHealth(4000).then(setPingResult);
                  }}
                >
                  Save &amp; Ping
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setApiBaseOverride(null);
                    setApiUrlInput(getApiBase());
                    pingBackendHealth(4000).then(setPingResult);
                  }}
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Auto
                </Button>
              </div>
              {pingResult && (
                <div className="rounded-md border border-border bg-surface-subtle px-3 py-2">
                  <span className="font-medium">
                    Status:{" "}
                    <strong className={pingResult.healthy ? "text-[#16A34A]" : "text-[#DC2626]"}>
                      {pingResult.healthy ? `CONNECTED (${pingResult.latencyMs}ms)` : "UNREACHABLE"}
                    </strong>
                  </span>
                  {pingResult.error && <p className="mt-1 text-muted">{pingResult.error}</p>}
                </div>
              )}
            </div>
          </Card>
        </div>
      )}

      {tab === "account" && (
        <div className="grid gap-5 lg:grid-cols-2">
          <Card>
            <SectionHeader
              title="Account Profile"
              description={user ? `Signed in as ${user.email} · role: ${user.role}` : "Operator metadata"}
            />
            <div className="space-y-3 p-5 text-xs">
              <div>
                <label className="mb-1 block font-medium text-foreground">Full Name</label>
                <input
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground"
                />
              </div>
              <div>
                <label className="mb-1 block font-medium text-foreground">Department</label>
                <input
                  value={department}
                  onChange={(e) => setDepartment(e.target.value)}
                  className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground"
                />
              </div>
              <Button
                size="sm"
                loading={updateProfileMutation.isPending}
                onClick={() => updateProfileMutation.mutate()}
              >
                Update Profile
              </Button>
            </div>
          </Card>

          <Card>
            <SectionHeader
              title="Password Rotation & Privileged Reauthentication"
              description="Rotate password (revokes other sessions) or confirm password for privileged controls"
            />
            <div className="space-y-4 p-5 text-xs">
              <div className="space-y-2.5">
                <p className="font-semibold text-foreground">Change Password</p>
                <input
                  type="password"
                  placeholder="Current password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground"
                />
                <input
                  type="password"
                  placeholder="New password (min 8 chars)"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground"
                />
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={!currentPassword || newPassword.length < 8}
                  loading={changePasswordMutation.isPending}
                  onClick={() => changePasswordMutation.mutate()}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  Rotate Password
                </Button>
              </div>

              <div className="space-y-2.5 border-t border-border pt-4">
                <p className="font-semibold text-foreground">Privileged-Action Reauthentication</p>
                <div className="flex gap-2">
                  <input
                    type="password"
                    placeholder="Enter current password to refresh reauth"
                    value={reauthPassword}
                    onChange={(e) => setReauthPassword(e.target.value)}
                    className="h-9 flex-1 rounded-md border border-border bg-surface-subtle px-3 text-foreground"
                  />
                  <Button
                    size="sm"
                    disabled={!reauthPassword}
                    loading={reauthMutation.isPending}
                    onClick={() => reauthMutation.mutate()}
                  >
                    Verify
                  </Button>
                </div>
              </div>
            </div>
          </Card>
        </div>
      )}

      {tab === "sessions" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-muted">
              Server-tracked user sessions bound to JWT tokens and token_version revocation.
            </p>
            <Button
              size="sm"
              variant="danger"
              loading={revokeAllMutation.isPending}
              onClick={() => revokeAllMutation.mutate()}
            >
              Revoke All Active Sessions
            </Button>
          </div>
          <DataTable
            rows={sessionsQuery.data?.items || []}
            columns={sessionColumns}
            rowKey={(r) => r.id}
            loading={sessionsQuery.isLoading}
            pageSize={10}
            emptyTitle="No sessions tracked"
            emptyDescription="Active authenticated sessions appear here."
          />
        </div>
      )}

      {tab === "notifications" && (
        <div className="space-y-5">
          <Card>
            <SectionHeader
              title="Security Notification Preferences"
              description="Alert routing across in-app feed and configured webhooks"
            />
            <div className="space-y-4 p-5 text-xs">
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                {[
                  { key: "notify_critical_blocks", label: "Critical Blocked Actions" },
                  { key: "notify_pending_approvals", label: "Pending Approval Requests" },
                  { key: "notify_agent_revoked", label: "Agent Revocations" },
                  { key: "notify_connector_errors", label: "Connector Failures" },
                ].map((item) => (
                  <label
                    key={item.key}
                    className="flex items-center gap-2 rounded-md border border-border bg-surface-subtle px-3 py-2 text-foreground"
                  >
                    <input
                      type="checkbox"
                      checked={Boolean(prefs[item.key as keyof NotificationPreferences])}
                      onChange={(e) =>
                        setPrefs((p) => ({ ...p, [item.key]: e.target.checked }))
                      }
                      className="h-4 w-4 accent-[#C62828]"
                    />
                    {item.label}
                  </label>
                ))}
              </div>
              <div className="flex items-center justify-between gap-2">
                <select
                  value={prefs.digest_frequency}
                  onChange={(e) =>
                    setPrefs((p) => ({
                      ...p,
                      digest_frequency: e.target.value as NotificationPreferences["digest_frequency"],
                    }))
                  }
                  aria-label="Digest frequency"
                  className="h-8 rounded-md border border-border bg-surface-subtle px-2.5 text-foreground"
                >
                  <option value="realtime">Real-Time Alerts</option>
                  <option value="hourly">Hourly Digest</option>
                  <option value="daily">Daily Summary</option>
                </select>
                <Button
                  size="sm"
                  variant="secondary"
                  loading={savePrefsMutation.isPending}
                  onClick={() => savePrefsMutation.mutate()}
                >
                  Save Preferences
                </Button>
              </div>
            </div>
          </Card>

          <Card>
            <SectionHeader
              title="Workspace Document Corpus & Untrusted Upload Sandbox"
              description="Uploaded .txt/.md/.csv/.json files are quarantined as UNTRUSTED"
              actions={
                <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-md border border-border bg-surface-subtle px-3 text-xs font-medium text-foreground hover:bg-surface-hover">
                  <Upload className="h-3.5 w-3.5" />
                  Upload Untrusted File
                  <input
                    type="file"
                    accept=".txt,.md,.csv,.json"
                    onChange={handleUpload}
                    className="hidden"
                  />
                </label>
              }
            />
            <div className="p-5">
              {uploadMsg && (
                <div className="mb-4 rounded-md border border-[#C62828]/30 bg-[#C62828]/10 px-3 py-2 text-xs text-foreground">
                  {uploadMsg}
                </div>
              )}
              <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                {docsQuery.data?.items?.map((d) => (
                  <div
                    key={d.id}
                    className="rounded-md border border-border bg-surface-subtle p-3 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      <FileText className="h-3.5 w-3.5 text-muted" />
                      <p className="truncate font-mono font-semibold text-foreground">
                        {d.filename}
                      </p>
                    </div>
                    <div className="mt-2 flex items-center gap-2">
                      <TrustBadge trust={d.trust_level} />
                      <span className="rounded border border-border bg-surface px-1.5 py-0.5 text-[10px] text-muted">
                        {d.sensitivity_level}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </Card>
        </div>
      )}
    </AppShell>
  );
}
