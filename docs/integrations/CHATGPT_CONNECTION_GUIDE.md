# OpenAI ChatGPT & Responses API Connection Guide

## Supported Integration Methods

1. **OpenAI Responses API (`type: "mcp"`)** — `PARTIALLY_VERIFIED` (requires public HTTPS `server_url` for OpenAI cloud egress).
2. **ChatGPT Custom GPT Actions (OpenAPI 3.1)** — export schema via `GET /api/v2/platform-connectors/connections/{id}/export?format=openapi`.
3. **OpenAI `tool_calls` SDK Interception (`VERIFIED`)** — intercept OpenAI `chat.completions` / Responses `function_call` locally in Python (`as_openai_function_handler`) or Node.js (`handleOpenAIToolCall`).

## Local OpenAI SDK Example (Verified Locally)

```typescript
import { AgentShieldClient } from "@agentshield/sdk";

const shield = new AgentShieldClient({
  baseUrl: process.env.AGENTSHIELD_BASE_URL!,
  apiKey: process.env.AGENTSHIELD_API_KEY!,
});

const decision = await shield.handleOpenAIToolCall({
  toolCall: openAIMessage.tool_calls[0],
  context: { user_request: userPrompt },
  localHandler: async (args) => localAction(args),
});
```

## OpenAI Responses API Remote MCP Snippet (Public HTTPS Required)

```json
{
  "type": "mcp",
  "server_label": "agentshield_gateway",
  "server_url": "https://<PUBLIC_HTTPS_HOST>/mcp",
  "headers": {
    "Authorization": "Bearer ${AGENTSHIELD_API_KEY}"
  }
}
```

## Limitations

- OpenAI cloud servers cannot reach `http://localhost:8000` or private RFC1918 LAN IPs. Deploy AgentShield behind TLS/HTTPS before attaching OpenAI cloud Developer Mode or Custom GPT Actions.
- End-to-end OpenAI cloud roundtrip was not executed in this local validation run because no OpenAI API key or public HTTPS deployment was configured.
