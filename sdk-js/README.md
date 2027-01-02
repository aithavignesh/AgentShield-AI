# AgentShield AI JavaScript / TypeScript SDK (`agentshield-sdk`)

Fail-closed Node.js 18+ & TypeScript client for routing AI agent tool calls and MCP invocations through AgentShield Gateway v2.

## Build & Usage

```bash
cd sdk-js && npm run build
```

```ts
import { AgentShieldClient } from "agentshield-sdk";

const client = new AgentShieldClient({
  baseUrl: "http://localhost:8000",
  apiKey: process.env.AGENTSHIELD_API_KEY!,
  signRequests: true,
});

// 1. Direct Gateway Tool Execution
const res = await client.executeTool({
  toolName: "email",
  operation: "list_emails",
  arguments: { limit: 3 },
  context: { user_request: "Read my latest emails" },
});

// 2. OpenAI ChatCompletions / Responses tool_call Guard
const guardedOpenAI = await client.handleOpenAIToolCall({
  toolCall: { function: { name: "email__list_emails", arguments: '{"limit": 3}' } },
  context: { user_request: "Summarize my inbox" },
});

// 3. Remote MCP JSON-RPC Helper
const mcpTools = await client.listMcpTools();
const mcpResult = await client.callMcpTool({
  name: "email__list_emails",
  arguments: { limit: 3 },
  context: { user_request: "Summarize my inbox" },
});
```
