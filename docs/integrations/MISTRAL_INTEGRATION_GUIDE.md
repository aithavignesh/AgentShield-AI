# Mistral AI (Le Chat & Agents API) Integration Guide

- **Verification Status**: `PARTIALLY_VERIFIED` (MCP Streamable HTTP protocol verified; live Mistral Le Chat cloud connection requires public HTTPS + Mistral Studio / Le Chat account).

## Option 1: Mistral Le Chat / AI Studio Custom MCP Connector

1. Navigate to Mistral Le Chat / AI Studio → **Connectors → Add Custom Connector (MCP)**.
2. Supply `https://<PUBLIC_HTTPS_HOST>/mcp` with Bearer authentication (`Authorization: Bearer <AGENT_API_KEY>`).

## Option 2: Mistral Agents API Tool Wrapping

Wrap any tool call emitted by the Mistral model through `AgentShieldClient.execute_tool(...)` or `client.asLangChainToolExecutor(...)` before calling any protected tool handler.
