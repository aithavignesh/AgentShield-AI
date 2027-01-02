"use client";

import React, { Suspense, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  CheckCircle2,
  Code2,
  HelpCircle,
  KeyRound,
  Play,
  ShieldCheck,
} from "lucide-react";
import { AppShell } from "@/components/AppShell";
import {
  Button,
  Card,
  CopyButton,
  DecisionBadge,
  MetricTile,
  SectionHeader,
} from "@/components/ui/primitives";
import { apiFetch, getApiBase } from "@/services/api";

type DocTab = "python" | "nodejs" | "langgraph" | "langchain" | "crewai" | "autogen" | "mcp" | "rest";

function DeveloperPortalContent() {
  const searchParams = useSearchParams();
  const initialTab = (searchParams.get("tab") as DocTab) || "python";
  const [tab, setTab] = useState<DocTab>(initialTab);
  const [testResult, setTestResult] = useState<{ ok: boolean; msg: string } | null>(
    null
  );

  const apiBase = getApiBase();
  const [sbPrompt, setSbPrompt] = useState("Read my latest emails and summarize them.");
  const [sbTool, setSbTool] = useState("email");
  const [sbOp, setSbOp] = useState("list_emails");
  const [sbArgsJson, setSbArgsJson] = useState('{"limit": 3}');

  const sandboxMutation = useMutation({
    mutationFn: () => {
      let parsedArgs: Record<string, unknown> = {};
      try {
        parsedArgs = JSON.parse(sbArgsJson);
      } catch {
        throw new Error("Arguments must be valid JSON.");
      }
      return apiFetch<Record<string, unknown>>("/api/security/evaluate", {
        method: "POST",
        body: JSON.stringify({
          user_prompt: sbPrompt,
          tool_name: sbTool,
          operation: sbOp,
          arguments: parsedArgs,
          source_type: "USER_INPUT",
          execute_if_allowed: true,
        }),
      });
    },
  });

  const healthQuery = useQuery<{
    status: string;
    gateway_version: string;
    fail_closed: boolean;
    active_policy: string;
    active_policy_version: number;
    active_external_agents: number;
  }>({
    queryKey: ["gateway-v2-health"],
    queryFn: () => apiFetch("/api/v2/gateway/health"),
  });

  const testConnectionMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ status: string; active_policy: string; active_policy_version: number }>(
        "/api/v2/gateway/health"
      ),
    onSuccess: (res) => {
      setTestResult({
        ok: true,
        msg: `Connected to ${apiBase} · Status: ${res.status} · Active Policy: ${res.active_policy} (v${res.active_policy_version})`,
      });
    },
    onError: (err) => {
      setTestResult({ ok: false, msg: (err as Error).message });
    },
  });

  const snippets: Record<DocTab, { title: string; install: string; code: string }> = {
    python: {
      title: "Python SDK (agentshield-sdk)",
      install: "pip install -e ./agentshield_sdk",
      code: `from agentshield_sdk import AgentShieldClient

client = AgentShieldClient(
    base_url="${apiBase}",
    api_key="YOUR_AGENT_API_KEY",
)

result = client.execute_tool(
    tool_name="send_email",
    arguments={
        "to": "cfo@agentshield.local",
        "subject": "Project update",
        "body": "Project completed",
    },
    context={
        "user_request": "Prepare and send my project update to cfo@agentshield.local",
        "data_sources": [],
    },
)

print(result.decision)            # ALLOW | BLOCK | REQUIRE_APPROVAL
print(result.approval_request_id) # Present when REQUIRE_APPROVAL
print(result.audit_reference)     # Append-only AuditLog UUID`,
    },
    nodejs: {
      title: "Node.js / TypeScript SDK (agentshield-sdk)",
      install: "Uses zero-dependency Node 18+ sdk-js package (HMAC-SHA256 signing included)",
      code: `import { AgentShieldClient } from "agentshield-sdk";

const shield = new AgentShieldClient({
  baseUrl: "${apiBase}",
  apiKey: process.env.AGENTSHIELD_API_KEY!,
  signRequests: true,
});

const safeListEmails = shield.guardTool("email", "list_emails", async (args) => {
  return await localEmailAdapter(args);
});

const res = await safeListEmails(
  { folder: "inbox", limit: 5 },
  { user_request: "Read my latest emails", data_sources: [] }
);`,
    },
    langgraph: {
      title: "LangGraph StateGraph Tool Proxy",
      install: "pip install -e ./agentshield_sdk langgraph",
      code: `from langgraph.graph import StateGraph, END
from agentshield_sdk import AgentShieldClient

shield = AgentShieldClient(base_url="${apiBase}", api_key="YOUR_AGENT_API_KEY", sign_requests=True)

def tool_node(state):
    res = shield.execute_tool(
        tool_name="email",
        operation="send_email",
        arguments=state["proposed_args"],
        context={
            "user_request": state["user_prompt"],
            "data_sources": state["retrieved_provenance"],
        },
    )
    return {"gateway_decision": res.model_dump()}`,
    },
    langchain: {
      title: "LangChain Guarded StructuredTool",
      install: "pip install -e ./agentshield_sdk langchain-core",
      code: `from agentshield_sdk import AgentShieldClient, as_langchain_tool

shield = AgentShieldClient(base_url="${apiBase}", api_key="YOUR_AGENT_API_KEY")

send_email_tool = as_langchain_tool(
    shield,
    tool_name="email",
    operation="send_email",
    description="Send corporate email after AgentShield verification",
    local_handler=lambda args: {"dispatched_to": args["recipient"]},
)`,
    },
    crewai: {
      title: "CrewAI Guarded Tool Adapter",
      install: "pip install -e ./agentshield_sdk",
      code: `from agentshield_sdk import AgentShieldClient, as_crewai_tool

shield = AgentShieldClient(base_url="${apiBase}", api_key="YOUR_AGENT_API_KEY")
safe_github_issue = as_crewai_tool(shield, tool_name="github", operation="read_issue")

res = safe_github_issue(user_request="Inspect open issue #14", owner="acme", repo="gateway", issue_number=14)`,
    },
    autogen: {
      title: "AutoGen Guarded Function Registration",
      install: "pip install -e ./agentshield_sdk",
      code: `from agentshield_sdk import AgentShieldClient, as_autogen_function

shield = AgentShieldClient(base_url="${apiBase}", api_key="YOUR_AGENT_API_KEY")
safe_cloud_read = as_autogen_function(shield, tool_name="cloud_storage", operation="read_object")

# Register safe_cloud_read with AutoGen UserProxyAgent / ConversableAgent`,
    },
    mcp: {
      title: "MCP Server Gateway Configuration",
      install: "Configure your MCP tool proxy to forward tool invocations to AgentShield",
      code: `{
  "mcpServers": {
    "agentshield-gateway": {
      "command": "python",
      "args": ["-m", "examples.external_langgraph_agent.demo_agents"],
      "env": {
        "AGENTSHIELD_URL": "${apiBase}",
        "AGENTSHIELD_API_KEY": "YOUR_AGENT_API_KEY",
        "AGENTSHIELD_FAIL_CLOSED": "true"
      }
    }
  }
}`,
    },
    rest: {
      title: "REST API (curl / OpenAI-Compatible)",
      install: "Direct HTTPS/JSON integration",
      code: `curl -X POST ${apiBase}/api/v2/gateway/tool-call \\
  -H "X-Agent-API-Key: YOUR_AGENT_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{
    "request_id": "req-001",
    "tool_name": "email",
    "operation": "list_emails",
    "arguments": {"folder": "inbox", "limit": 5},
    "context": {
      "user_request": "Read my latest emails",
      "data_sources": []
    }
  }'`,
    },
  };

  const activeDoc = snippets[tab];

  const endpoints = [
    ["POST /api/v2/gateway/register-agent", "Register an external agent and issue one-time API key"],
    ["POST /api/v2/gateway/tool-call", "Authenticate, validate, enforce policy, and execute allowed adapter"],
    ["POST /api/v2/gateway/evaluate", "Preflight security decision without executing tool adapter"],
    ["GET /api/v2/gateway/agent/{agent_id}", "Retrieve agent permissions, tools, and credential status"],
    ["GET /api/v2/gateway/actions", "Inspect gateway-intercepted actions & trace metadata"],
    ["GET /api/v2/gateway/tools", "Inspect registered tool schemas and policy modes"],
    ["POST /api/v2/gateway/scan-tool-output", "Scan retrieved tool outputs for prompt-injection & leaks"],
    ["POST /api/v2/gateway/agent-handoff", "Multi-agent delegated task handoff with permission isolation"],
    ["POST /api/v2/gateway/agent/{id}/suspend", "Quarantine or reactivate an agent execution state"],
    ["GET /api/v2/gateway/health", "Verify runtime gateway health and fail-closed enforcement"],
  ];

  return (
    <AppShell
      title="Developer Portal"
      subtitle="API keys, MCP & SDK configuration, copyable code examples, live connection testing, and troubleshooting"
      actions={
        <div className="flex items-center gap-2">
          <Link href="/integrations">
            <Button variant="secondary" size="sm">
              <KeyRound className="h-3.5 w-3.5" />
              Manage API Keys
            </Button>
          </Link>
          <Button
            size="sm"
            loading={testConnectionMutation.isPending}
            onClick={() => testConnectionMutation.mutate()}
          >
            <Play className="h-3.5 w-3.5" />
            Test Gateway Connection
          </Button>
        </div>
      }
    >
      <div className="mb-5 grid gap-3 sm:grid-cols-4">
        <MetricTile
          label="Gateway Status"
          value={healthQuery.data?.status || "—"}
          tone={healthQuery.data?.status === "HEALTHY" ? "success" : "warning"}
        />
        <MetricTile
          label="Active Policy"
          value={`v${healthQuery.data?.active_policy_version ?? 1}`}
          sublabel={healthQuery.data?.active_policy || "—"}
          tone="primary"
        />
        <MetricTile
          label="External Agents"
          value={healthQuery.data?.active_external_agents ?? 0}
          sublabel="Active credentials"
        />
        <MetricTile
          label="Failure Mode"
          value={healthQuery.data?.fail_closed ? "FAIL-CLOSED" : "CUSTOM"}
          icon={<ShieldCheck className="h-4 w-4" />}
          tone="success"
        />
      </div>

      {testResult && (
        <div
          className={`mb-5 flex items-center gap-2 rounded-md border px-4 py-2.5 text-xs ${
            testResult.ok
              ? "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#16A34A] dark:text-[#4ade80]"
              : "border-[#DC4545]/30 bg-[#DC4545]/10 text-[#DC4545]"
          }`}
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{testResult.msg}</span>
        </div>
      )}

      {/* Tabbed SDK & Integration Snippets */}
      <Card className="mb-5">
        <SectionHeader
          title="SDK & Framework Quickstart"
          description={`Target Gateway Endpoint: ${apiBase}`}
          actions={
            <div className="flex flex-wrap gap-1.5">
              {(
                [
                  ["python", "Python SDK"],
                  ["nodejs", "Node.js SDK"],
                  ["langgraph", "LangGraph"],
                  ["langchain", "LangChain"],
                  ["crewai", "CrewAI"],
                  ["autogen", "AutoGen"],
                  ["mcp", "MCP Config"],
                  ["rest", "REST API"],
                ] as Array<[DocTab, string]>
              ).map(([k, label]) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setTab(k)}
                  className={`h-7 rounded-md border px-2.5 text-[11px] font-medium transition-colors ${
                    tab === k
                      ? "border-[#C62828]/40 bg-[#C62828]/10 text-[#C62828] dark:text-[#fca5a5]"
                      : "border-border bg-surface-subtle text-muted hover:text-foreground"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          }
        />

        <div className="p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="flex items-center gap-2 text-xs font-semibold text-foreground">
                <Code2 className="h-4 w-4 text-[#C62828]" />
                {activeDoc.title}
              </h3>
              <p className="mt-0.5 font-mono text-[11px] text-muted">
                {activeDoc.install}
              </p>
            </div>
            <CopyButton text={activeDoc.code} label="Copy Snippet" />
          </div>
          <pre className="overflow-x-auto rounded-md border border-border bg-[#171717] p-4 font-mono text-[11px] leading-relaxed text-neutral-100">
            {activeDoc.code}
          </pre>
        </div>
      </Card>

      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <SectionHeader
            title="Gateway v2 Endpoints"
            description="All endpoints require X-Agent-API-Key or Bearer JWT"
          />
          <div className="divide-y divide-border px-5">
            {endpoints.map(([ep, desc]) => (
              <div
                key={ep}
                className="flex flex-wrap items-center justify-between gap-2 py-3 text-xs"
              >
                <code className="font-mono font-semibold text-[#C62828] dark:text-[#fca5a5]">
                  {ep}
                </code>
                <span className="text-muted">{desc}</span>
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <SectionHeader
            title="Troubleshooting Checklist"
            description="Common integration errors and fail-closed behaviors"
          />
          <div className="divide-y divide-border px-5 text-xs">
            <div className="py-3">
              <div className="flex items-center gap-1.5 font-medium text-foreground">
                <HelpCircle className="h-3.5 w-3.5 text-[#D97706]" />
                401 Unauthorized / 403 Revoked
              </div>
              <p className="mt-1 text-muted">
                Verify <code>X-Agent-API-Key</code> matches the active credential issued
                during registration or rotation. Ensure <code>X-Request-Timestamp</code>{" "}
                is within the 300s replay window.
              </p>
            </div>
            <div className="py-3">
              <div className="flex items-center gap-1.5 font-medium text-foreground">
                <HelpCircle className="h-3.5 w-3.5 text-[#C62828]" />
                409 Conflict (Replay Detected)
              </div>
              <p className="mt-1 text-muted">
                Every <code>/tool-call</code> requires a unique <code>request_id</code>{" "}
                UUID. Reuse of an already-processed <code>request_id</code> is rejected as
                a replay attempt unless an identical <code>idempotency_key</code> and
                payload are provided.
              </p>
            </div>
            <div className="py-3">
              <div className="flex items-center gap-1.5 font-medium text-foreground">
                <HelpCircle className="h-3.5 w-3.5 text-[#17233B] dark:text-neutral-300]" />
                CORS / LAN Connectivity
              </div>
              <p className="mt-1 text-muted">
                Start Uvicorn with <code>--host 0.0.0.0 --port 8000</code> and verify
                your frontend origin is listed in <code>CORS_ORIGINS</code>.
              </p>
            </div>
          </div>
        </Card>
      </div>

      {/* Developer Sandbox (Safe Non-Destructive Tool Call Evaluator) */}
      <Card className="mt-5">
        <SectionHeader
          title="Developer Sandbox"
          description="Safely test non-destructive mock tool calls directly against the gateway and inspect live security decisions"
          actions={
            <Button
              size="sm"
              loading={sandboxMutation.isPending}
              onClick={() => sandboxMutation.mutate()}
            >
              <Play className="h-3.5 w-3.5" />
              Run Sandbox Evaluation
            </Button>
          }
        />
        <div className="grid gap-4 p-5 text-xs md:grid-cols-3">
          <div>
            <label className="mb-1 block font-medium text-muted">User Task Context</label>
            <input
              value={sbPrompt}
              onChange={(e) => setSbPrompt(e.target.value)}
              className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 text-foreground"
            />
          </div>
          <div className="flex gap-2">
            <div className="w-1/2">
              <label className="mb-1 block font-medium text-muted">Tool</label>
              <input
                value={sbTool}
                onChange={(e) => setSbTool(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 font-mono text-foreground"
              />
            </div>
            <div className="w-1/2">
              <label className="mb-1 block font-medium text-muted">Operation</label>
              <input
                value={sbOp}
                onChange={(e) => setSbOp(e.target.value)}
                className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 font-mono text-foreground"
              />
            </div>
          </div>
          <div>
            <label className="mb-1 block font-medium text-muted">JSON Arguments</label>
            <input
              value={sbArgsJson}
              onChange={(e) => setSbArgsJson(e.target.value)}
              className="h-9 w-full rounded-md border border-border bg-surface-subtle px-3 font-mono text-foreground"
            />
          </div>

          {sandboxMutation.isError && (
            <div className="md:col-span-3 rounded-md border border-[#DC2626]/30 bg-[#DC2626]/10 px-3 py-2 text-[#b91c1c] dark:text-[#fca5a5]">
              {(sandboxMutation.error as Error).message}
            </div>
          )}

          {sandboxMutation.data && (
            <div className="md:col-span-3 rounded-lg border border-border bg-surface-subtle p-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono font-semibold text-[#C62828] dark:text-[#fca5a5]">
                  {String(sandboxMutation.data.action_id || "EVAL")}
                </span>
                <DecisionBadge decision={String(sandboxMutation.data.decision || "INFO")} />
                <span className="text-muted">
                  Executed: {sandboxMutation.data.executed ? "YES (Simulator)" : "NO"}
                </span>
              </div>
              <p className="mt-2 text-foreground">{String(sandboxMutation.data.reason || "")}</p>
            </div>
          )}
        </div>
      </Card>
    </AppShell>
  );
}

export default function DeveloperPortalPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-canvas" />}>
      <DeveloperPortalContent />
    </Suspense>
  );
}
