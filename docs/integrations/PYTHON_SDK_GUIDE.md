# Python SDK Integration Guide (`agentshield_sdk`)

## Installation

```bash
pip install -e ./agentshield_sdk
```

## Direct Gateway Execution & Approval Polling

```python
from agentshield_sdk import AgentShieldClient

client = AgentShieldClient(
    base_url="http://127.0.0.1:8000",
    api_key="ags_live_...",
    sign_requests=True,  # optional HMAC-SHA256
)

res = client.execute_tool(
    tool_name="email",
    operation="send_email",
    arguments={"to": "alice@company.test", "subject": "Update", "body": "Ready"},
    context={"user_request": "Send project update to Alice"},
)

if res.requires_approval:
    status = client.get_action_status(res.action_id)
```

## Framework Adapters (LangGraph, LangChain, CrewAI, AutoGen, OpenAI)

- **LangGraph**: `AgentShieldToolNode(client, handlers={...})` or `as_langgraph_tool(client, tool_name=...)`.
- **OpenAI `tool_calls`**: `as_openai_function_handler(client, handlers={...})`.
- **LangChain / CrewAI / AutoGen**: `as_langchain_tool`, `as_crewai_tool`, `as_autogen_function`.
- **MCP Client Helpers**: `client.list_mcp_tools()` and `client.call_mcp_tool(name="email__list_emails", arguments={}, context=...)`.

Every adapter **fails closed**: timeouts or unreachable gateways raise `AgentShieldUnavailableError` and never fall back to direct local execution.
