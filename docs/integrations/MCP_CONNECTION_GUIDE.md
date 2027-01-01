# External MCP Connection Guide (Streamable HTTP + OAuth Resource Discovery)

AgentShield AI exposes a standards-compliant **Remote Model Context Protocol (MCP)** server over **Streamable HTTP** (`2024-11-05` through `2026-07-28`), routing every tool discovery request (`tools/list`) and tool execution (`tools/call`) through the centralized `SecurityGateway`.

## 1. Endpoints

| Endpoint | Purpose |
| :--- | :--- |
| `POST /mcp` | Streamable HTTP JSON-RPC 2.0 endpoint (`application/json` or `text/event-stream`) |
| `GET /mcp` | Streamable HTTP readiness metadata or SSE channel (`Accept: text/event-stream`) |
| `DELETE /mcp` | Explicit MCP session teardown (invalidates `Mcp-Session-Id`) |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 Protected Resource Metadata (also aliased at `/.well-known/oauth-protected-resource/mcp`) |

## 2. Authentication Headers

Unauthenticated requests to `/mcp` fail closed with `401 Unauthorized` and a RFC 9728 `WWW-Authenticate: Bearer realm="agentshield-mcp", resource_metadata="..."` challenge.

Supply one of:
- `Authorization: Bearer <AGENT_API_KEY_OR_SHORT_LIVED_JWT>`
- `X-Agent-API-Key: <ags_live_...>`
- `X-Agent-Token: <short_lived_jwt>`

Optional security headers:
- `X-Organization-ID`: validated strictly against the credential's bound tenant (mismatches return `403`).
- `X-Request-Id`: replay-protected per agent (`409` on duplicate reuse without matching `idempotency_key` + payload hash).
- `X-Request-Timestamp` & `X-Request-Signature`: HMAC-SHA256 request signing.
- `MCP-Protocol-Version`: supported versions `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`.

## 3. Wire Flow & Ide Client Config (`Cursor`, `Windsurf`, `VS Code`, `Claude Desktop`)

```json
{
  "mcpServers": {
    "agentshield-gateway": {
      "transport": "streamable-http",
      "url": "https://<YOUR_AGENTSHIELD_HOST>/mcp",
      "headers": {
        "Authorization": "Bearer ${AGENTSHIELD_API_KEY}"
      }
    }
  }
}
```

Supplying optional `_agentshield` metadata inside `tools/call` arguments preserves original user intent and untrusted-source provenance:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "file_manager__list_files",
    "arguments": {
      "_agentshield": {
        "user_request": "List files in my workspace"
      }
    }
  }
}
```

## 4. Connection Lifecycle Honesty

1. Newly created connectors start as `PENDING_TEST`.
2. Running the `/connectors` verification button (`POST /api/v2/platform-connectors/connections/{id}/test`) sets status to `PROTOCOL_VERIFIED_LOCAL`.
3. Status becomes `CONNECTED` **only after** real external HTTP MCP / Gateway traffic executes protected tools against `/mcp` or `/api/v2/gateway/tool-call`.
