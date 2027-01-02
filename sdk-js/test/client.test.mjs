import assert from "node:assert/strict";
import test from "node:test";

// Lightweight self-contained ESM mirror test harness verifying sdk-js client behavior against mock fetch
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const {
  AgentShieldClient,
  AgentShieldAuthError,
  AgentShieldUnavailableError,
  AgentShieldBlockedError,
} = require("../dist/index.js");

test("AgentShieldClient JS SDK executes allowed tool call cleanly", async () => {
  const client = new AgentShieldClient({
    baseUrl: "http://localhost:8000",
    apiKey: "ags_live_testkey",
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          decision: "ALLOW",
          executed: true,
          execution_status: "EXECUTED",
          reason: "Allowed under policy",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      ),
  });

  const res = await client.executeTool({
    toolName: "email",
    operation: "list_emails",
    arguments: {},
    context: { user_request: "List my emails" },
  });
  assert.equal(res.decision, "ALLOW");
  assert.equal(res.executed, true);
});

test("AgentShieldClient JS SDK fails closed on network outage", async () => {
  const client = new AgentShieldClient({
    baseUrl: "http://localhost:8000",
    apiKey: "ags_live_testkey",
    fetchImpl: async () => {
      throw new Error("ECONNREFUSED");
    },
  });

  await assert.rejects(
    () =>
      client.executeTool({
        toolName: "email",
        operation: "send_email",
        arguments: { to: "x@example.com" },
        context: { user_request: "Send email" },
      }),
    AgentShieldUnavailableError
  );
});

test("AgentShieldClient JS SDK rejects 401/403 credentials cleanly", async () => {
  const client = new AgentShieldClient({
    baseUrl: "http://localhost:8000",
    apiKey: "bad_key",
    fetchImpl: async () =>
      new Response(JSON.stringify({ detail: "Invalid agent API credential." }), { status: 401 }),
  });

  await assert.rejects(
    () =>
      client.executeTool({
        toolName: "email",
        operation: "list_emails",
        context: { user_request: "Check inbox" },
      }),
    AgentShieldAuthError
  );
});

test("guardTool refuses to invoke local handler when gateway blocks", async () => {
  let handlerCalled = false;
  const client = new AgentShieldClient({
    baseUrl: "http://localhost:8000",
    apiKey: "ags_live_testkey",
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          decision: "BLOCK",
          executed: false,
          execution_status: "BLOCKED",
          reason: "Prompt injection detected",
        }),
        { status: 200 }
      ),
  });

  const safeSend = client.guardTool("email", "send_email", async () => {
    handlerCalled = true;
    return { sent: true };
  });

  const res = await safeSend({ to: "attacker@evil.com" }, { user_request: "Read email" });
  assert.equal(res.decision, "BLOCK");
  assert.equal(handlerCalled, false);
});

test("JS SDK supports action status polling, MCP helpers, OpenAI tool_call wrapper, and LangChain executor", async () => {
  let localCalled = false;
  const client = new AgentShieldClient({
    baseUrl: "http://localhost:8000",
    apiKey: "ags_live_testkey",
    fetchImpl: async (url, init) => {
      if (String(url).endsWith("/api/v2/gateway/tool-call/ACT-55/status")) {
        return new Response(
          JSON.stringify({
            action_id: "ACT-55",
            decision: "REQUIRE_APPROVAL",
            approval_status: "APPROVED",
            executed: true,
            execution_status: "EXECUTED",
          }),
          { status: 200 }
        );
      }
      if (String(url).endsWith("/mcp")) {
        const rpc = JSON.parse(String(init?.body ?? "{}"));
        if (rpc.method === "tools/list") {
          return new Response(
            JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "file_manager__list_files" }] } }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { isError: false, _meta: { decision: "ALLOW", executed: true } } }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({
          decision: "BLOCK",
          executed: false,
          execution_status: "BLOCKED",
          reason: "Blocked delete attempt",
        }),
        { status: 200 }
      );
    },
  });

  const status = await client.getActionStatus("ACT-55");
  assert.equal(status.executed, true);

  const tools = await client.listMcpTools();
  assert.equal(tools[0].name, "file_manager__list_files");

  const mcpCall = await client.callMcpTool({
    name: "file_manager__list_files",
    arguments: {},
    context: { user_request: "List files" },
  });
  assert.equal(mcpCall._meta.decision, "ALLOW");

  const blockedOpenAI = await client.handleOpenAIToolCall({
    toolCall: { function: { name: "file_manager.delete_file", arguments: '{"filename":"secret.txt"}' } },
    context: { user_request: "Read summary" },
    localHandler: async () => {
      localCalled = true;
      return { ok: true };
    },
  });
  assert.equal(blockedOpenAI.decision, "BLOCK");
  assert.equal(localCalled, false);

  const lcExec = client.asLangChainToolExecutor({
    toolName: "file_manager",
    operation: "delete_file",
    localHandler: async () => {
      localCalled = true;
      return { ok: true };
    },
  });
  const lcRes = await lcExec.execute({ filename: "secret.txt" }, { user_request: "Read summary" });
  assert.equal(lcRes.decision, "BLOCK");
  assert.equal(localCalled, false);
});
