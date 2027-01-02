# Microsoft Copilot Studio Integration Guide

- **Verification Status**: `PARTIALLY_VERIFIED` (MCP Streamable HTTP and Power Platform OpenAPI 3.1 manifest generation verified locally; live Microsoft 365 cloud execution requires public HTTPS + Power Platform tenant).

## Connection Options

1. **Native MCP Tool in Copilot Studio**:
   - In Microsoft Copilot Studio → **Agent → Tools → Add a tool → Model Context Protocol (MCP)**.
   - Set Streamable HTTP endpoint to `https://<PUBLIC_HTTPS_HOST>/mcp` and configure Bearer API Key authentication (`Authorization: Bearer <AGENT_API_KEY>`).
2. **Power Platform OpenAPI Custom Connector**:
   - Download the exported schema via `GET /api/v2/platform-connectors/connections/{id}/export?format=openapi`.
   - Import the OpenAPI 3.1 specification as a Custom Connector in Power Apps / Copilot Studio with Bearer Security Scheme.

## Limitations

- Private localhost URLs are unreachable from Power Platform / Microsoft 365 connectors.
- Organization Power Platform DLP policies must allow custom HTTPS connectors to communicate with your hosted AgentShield domain.
