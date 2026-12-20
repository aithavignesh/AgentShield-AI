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
