# Google Gemini & Vertex AI / Gemini CLI Integration Guide

## Supported vs Unsupported Surfaces (Honest Compatibility)

| Surface | Status | Method |
| :--- | :--- | :--- |
| **Consumer Gemini Web Chat** | **UNSUPPORTED** | Vendor web chat does not allow registering arbitrary third-party Remote MCP or custom OpenAPI connectors. |
| **Gemini CLI (`mcp.json`)** | **PARTIALLY_VERIFIED** | Connect Gemini CLI directly to AgentShield `POST /mcp` over Streamable HTTP. |
| **Gemini API / Vertex AI (`google-genai`)** | **PARTIALLY_VERIFIED** | Export `function_declarations` from AgentShield and route every returned `function_call` through `AgentShieldClient.execute_tool()`. |

## 1. Gemini CLI (`~/.gemini/settings.json`)

```json
{
  "mcpServers": {
    "agentshield": {
      "httpUrl": "http://127.0.0.1:8000/mcp",
      "headers": {
        "Authorization": "Bearer ${AGENTSHIELD_API_KEY}"
      }
    }
  }
}
```

## 2. Gemini API / Vertex AI Function Calling Pattern

Fetch `GET /api/v2/platform-connectors/connections/{id}/export?format=gemini`, pass `function_declarations` to the Gemini model, and dispatch every model tool call fail-closed through `AgentShieldClient`:

```python
from agentshield_sdk import AgentShieldClient

client = AgentShieldClient(base_url="http://127.0.0.1:8000", api_key=AGENTSHIELD_KEY)
decision = client.execute_tool(
    tool_name=fn_call.name,
    arguments=dict(fn_call.args),
    context={"user_request": user_prompt},
)
```

- Live Gemini / Vertex AI cloud calls require `GEMINI_API_KEY` or Vertex AI project credentials (none configured on this local host).
