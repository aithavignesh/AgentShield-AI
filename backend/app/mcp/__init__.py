"""AgentShield Remote Model Context Protocol (MCP) Server."""

from app.mcp.server import handle_mcp_jsonrpc, list_permitted_mcp_tools

__all__ = ["handle_mcp_jsonrpc", "list_permitted_mcp_tools"]
