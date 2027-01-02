# Anthropic Claude Connection Guide

## Supported Integration Methods

1. **Claude Code CLI / Claude Desktop** (`VERIFIED` MCP wire protocol on localhost or remote HTTPS):
   ```bash
   claude mcp add --transport http agentshield http://127.0.0.1:8000/mcp \
     --header "Authorization: Bearer ${AGENTSHIELD_API_KEY}"
   ```
2. **Claude.ai Workspace Custom Connector** (`PARTIALLY_VERIFIED` — requires Anthropic plan eligibility and public HTTPS on port 443):
   - Open **Customize → Connectors → Add custom connector**.
   - Enter `https://<PUBLIC_HTTPS_HOST>/mcp` (RFC 9728 discovery at `/.well-known/oauth-protected-resource` is served automatically).
   - Provide your Bearer API key / short-lived agent token.

## Limitations

- Claude.ai cloud infrastructure requires public HTTPS and Anthropic-allowable egress.
- Claude Code / Claude Desktop binaries and Anthropic API credentials were not present on this local test machine, so wire compatibility was validated using external MCP HTTP/SSE subprocesses rather than a live Anthropic workspace account.
