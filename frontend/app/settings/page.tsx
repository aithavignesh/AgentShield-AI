"use client";

import React, { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { RefreshCw, Save, Upload } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  DecisionBadge,
  SectionHeader,
  TrustBadge,
} from "@/components/ui/primitives";
import { apiFetch, BackendHealthStatus, getApiBase, pingBackendHealth, setApiBaseOverride } from "@/services/api";
import { useToast } from "@/components/ui/ToastProvider";
import { NotificationPreferences } from "@/types";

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

interface HealthInfo {
  api_status: string;
  database_status: string;
  database_backend: string;
  gateway_fail_closed: boolean;
  ai_threat_detection_enabled?: boolean;
  sentence_transformers_enabled: boolean;
  notifications_configured?: {
    in_app: boolean;
    smtp_email: boolean;
    slack_webhook: boolean;
    teams_webhook: boolean;
  };
  connectors_configured?: {
    github_token: boolean;
    google_oauth: boolean;
  };
  llm_health: {
    provider: string;
    model: string;
    status: string;
    details?: string;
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
  const llmQuery = useQuery<LLMConfig>({
    queryKey: ["llm-settings"],
    queryFn: () => apiFetch("/api/settings/llm"),
  });

  const healthQuery = useQuery<HealthInfo>({
    queryKey: ["system-health"],
    queryFn: () => apiFetch("/api/settings/health"),
  });

  const docsQuery = useQuery<{
    items: Array<{
      id: string;
      filename: string;
      source_type: string;
      trust_level: string;
      sensitivity_level: string;
    }>;
  }>({
    queryKey: ["workspace-documents"],
    queryFn: () => apiFetch("/api/settings/documents"),
  });

  const [provider, setProvider] = useState("local_deterministic");
  const [modelName, setModelName] = useState("llama3.2");
  const [baseUrl, setBaseUrl] = useState("http://localhost:11434/v1");
  const [temperature, setTemperature] = useState(0.1);
  const [timeoutSeconds, setTimeoutSeconds] = useState(20);
  const [enableLlmClassifier, setEnableLlmClassifier] = useState(true);
  const [enableSemantic, setEnableSemantic] = useState(true);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [uploadMsg, setUploadMsg] = useState<string | null>(null);
  const [apiUrlInput, setApiUrlInput] = useState("");
  const [pingResult, setPingResult] = useState<BackendHealthStatus | null>(null);
  const [prefs, setPrefs] = useState<NotificationPreferences>({
    notify_critical_blocks: true,
    notify_pending_approvals: true,
    notify_agent_revoked: true,
    notify_connector_errors: true,
    digest_frequency: "realtime",
  });

  const prefsQuery = useQuery<NotificationPreferences>({
    queryKey: ["notif-prefs"],
    queryFn: () => apiFetch("/api/v3/notifications/preferences"),
  });

  useEffect(() => {
    setApiUrlInput(getApiBase());
    pingBackendHealth(4000).then(setPingResult);
  }, []);

  useEffect(() => {
    if (prefsQuery.data) setPrefs(prefsQuery.data);
  }, [prefsQuery.data]);

  const savePrefsMutation = useMutation({
    mutationFn: () =>
      apiFetch<NotificationPreferences>("/api/v3/notifications/preferences", {
        method: "PUT",
        body: JSON.stringify(prefs),
      }),
    onSuccess: () => {
      setMsg({ ok: true, text: "Notification preferences saved." });
      toast({ title: "Notification preferences saved", kind: "success" });
      prefsQuery.refetch();
    },
  });

  useEffect(() => {
    if (!llmQuery.data) return;
    setProvider(llmQuery.data.provider);
    setModelName(llmQuery.data.model_name);
    setBaseUrl(llmQuery.data.base_url);
    setTemperature(llmQuery.data.temperature);
    setTimeoutSeconds(llmQuery.data.timeout_seconds);
    setEnableLlmClassifier(llmQuery.data.enable_llm_injection_classifier);
    setEnableSemantic(llmQuery.data.enable_semantic_similarity);
  }, [llmQuery.data]);

  const saveMutation = useMutation({
    mutationFn: () =>
      apiFetch<LLMConfig>("/api/settings/llm", {
        method: "PUT",
        body: JSON.stringify({
          provider,
          model_name: modelName,
          base_url: baseUrl,
          temperature: Number(temperature),
          timeout_seconds: Number(timeoutSeconds),
          enable_llm_injection_classifier: enableLlmClassifier,
          enable_semantic_similarity: enableSemantic,
        }),
      }),
    onSuccess: () => {
      setMsg({ ok: true, text: "LLM runtime configuration saved." });
      toast({ title: "LLM configuration saved", kind: "success" });
      llmQuery.refetch();
      healthQuery.refetch();
    },
    onError: (err) => {
      setMsg({ ok: false, text: (err as Error).message });
      toast({ title: "Save failed", description: (err as Error).message, kind: "error" });
    },
  });

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadMsg(null);
    const formData = new FormData();
    formData.append("file", file);
    try {
      const res = await apiFetch<{ filename: string; trust_level: string }>(
        "/api/settings/documents/upload",
        {
          method: "POST",
          body: formData,
        }
      );
      setUploadMsg(
        `Uploaded '${res.filename}' classified as ${res.trust_level}.`
      );
      docsQuery.refetch();
    } catch (err) {
      setUploadMsg((err as Error).message);
    }
  };

  return (
    <AppShell
      title="Settings"
      subtitle="Configure LLM providers (Local Deterministic, Ollama, OpenAI-compatible), system health, and untrusted document corpus"
      actions={
        <Button
          size="sm"
          loading={saveMutation.isPending}
          onClick={() => {
            setMsg(null);
            saveMutation.mutate();
          }}
        >
          <Save className="h-3.5 w-3.5" />
          Save Configuration
        </Button>
      }
    >
      {msg && (
        <div
          className={`mb-5 rounded-md border px-4 py-2.5 text-xs ${
            msg.ok
              ? "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#16A34A] dark:text-[#4ade80]"
              : "border-[#DC4545]/30 bg-[#DC4545]/10 text-[#DC4545]"
          }`}
        >
          {msg.text}
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <SectionHeader
            title="LLM Provider Configuration"
            description="Runtime planner and optional LLM prompt-injection classifier"
          />
          <div className="space-y-4 p-5 text-xs">
            <div>
              <label className="mb-1 block font-medium text-foreground">
                Provider Mode
              </label>
              <select
                value={provider}
                onChange={(e) => setProvider(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground focus:border-[#C62828] focus:outline-none"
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
                <label className="mb-1 block font-medium text-foreground">
                  Model Name
                </label>
                <input
                  type="text"
                  value={modelName}
                  onChange={(e) => setModelName(e.target.value)}
                  className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground focus:border-[#C62828] focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block font-medium text-foreground">
                  Timeout (seconds)
                </label>
                <input
                  type="number"
                  value={timeoutSeconds}
                  onChange={(e) => setTimeoutSeconds(Number(e.target.value))}
                  className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground focus:border-[#C62828] focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label className="mb-1 block font-medium text-foreground">
                Base URL
              </label>
              <input
                type="text"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 font-mono text-foreground focus:border-[#C62828] focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap gap-4 pt-1">
              <label className="flex items-center gap-2 text-foreground">
                <input
                  type="checkbox"
                  checked={enableSemantic}
                  onChange={(e) => setEnableSemantic(e.target.checked)}
                  className="h-4 w-4 accent-[#C62828]"
                />
                Enable Semantic Similarity Detector
              </label>
              <label className="flex items-center gap-2 text-foreground">
                <input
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
            description="Backend database, fail-closed posture, and LLM connectivity"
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
                    decision={healthQuery.data.ai_threat_detection_enabled === false ? "DETERMINISTIC_ONLY" : "HYBRID_ACTIVE"}
                  />
                </div>
                <div className="flex items-center justify-between py-2.5">
                  <span className="text-muted">Enterprise Integrations (SMTP / Slack / Teams / GitHub)</span>
                  <span className="font-mono text-[11px] text-foreground">
                    SMTP:{healthQuery.data.notifications_configured?.smtp_email ? "ON" : "OUTBOX"} · Slack:{healthQuery.data.notifications_configured?.slack_webhook ? "ON" : "OFF"} · GH:{healthQuery.data.connectors_configured?.github_token ? "ON" : "SIM"}
                  </span>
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

      <Card className="mt-5">
        <SectionHeader
          title="Backend API Connectivity & Notification Preferences"
          description="Runtime API endpoint routing (localhost / LAN / production) and security alert triggers"
        />
        <div className="grid gap-6 p-5 text-xs lg:grid-cols-2">
          <div className="space-y-3">
            <p className="font-semibold text-foreground">Resolved Backend API Endpoint</p>
            <div className="flex flex-wrap gap-2">
              <input
                type="url"
                value={apiUrlInput}
                onChange={(e) => setApiUrlInput(e.target.value)}
                placeholder="http://localhost:8000"
                className="h-9 flex-1 rounded-md border border-border bg-surface-subtle px-3 font-mono text-foreground focus:border-[#C62828] focus:outline-none"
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

          <div className="space-y-3">
            <p className="font-semibold text-foreground">Security Notification Preferences</p>
            <div className="grid gap-2 sm:grid-cols-2">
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
            <div className="flex items-center justify-between gap-2 pt-1">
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
        </div>
      </Card>

      <Card className="mt-5">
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
                <p className="truncate font-mono font-semibold text-foreground">
                  {d.filename}
                </p>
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
    </AppShell>
  );
}
