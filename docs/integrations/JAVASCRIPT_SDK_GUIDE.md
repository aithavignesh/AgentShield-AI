# JavaScript / TypeScript SDK Integration Guide (`@agentshield/sdk`)

## Build & Setup (`sdk-js/`)

```bash
npm install
npm run build
npm test
```

## Core Usage

```typescript
import { AgentShieldClient } from "@agentshield/sdk";

const client = new AgentShieldClient({
  baseUrl: "http://127.0.0.1:8000",
  apiKey: process.env.AGENTSHIELD_API_KEY!,
  signRequests: true,
});

// Execute gated tool directly
const decision = await client.executeTool({
  toolName: "file_manager",
  operation: "list_files",
  arguments: {},
  context: { user_request: "List my workspace files" },
});

// Poll approval result
const latest = await client.getActionStatus(decision.action_id!);

// Intercept OpenAI tool_calls fail-closed
const oaResult = await client.handleOpenAIToolCall({
  toolCall: message.tool_calls[0],
  context: { user_request: prompt },
  localHandler: async (args) => myTool(args),
});

// MCP & LangChain.js / Vercel AI helpers
const tools = await client.listMcpTools();
const mcpRes = await client.callMcpTool({
  name: "file_manager__list_files",
  arguments: {},
  context: { user_request: prompt },
});
const lcExecutor = client.asLangChainToolExecutor({
  toolName: "file_manager",
  operation: "list_files",
  localHandler: async (args) => myTool(args),
});
```
