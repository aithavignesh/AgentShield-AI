# AgentShield AI Python SDK (`agentshield-sdk`)

Official fail-closed Python SDK and framework adapter suite for routing AI agent tool calls through the **AgentShield Runtime Security Gateway**.

## Installation

```powershell
pip install -e ./agentshield_sdk
```

## Quick Start (REST Gateway v2)

```python
from agentshield_sdk import AgentShieldClient

client = AgentShieldClient(
    base_url="http://localhost:8000",
    api_key="YOUR_AGENT_API_KEY",
    sign_requests=True,  # optional HMAC-SHA256 request signing
)

result = client.execute_tool(
    tool_name="send_email",
    arguments={
        "to": "cfo@agentshield.local",
        "subject": "Project update",
        "body": "Project completed",
    },
    context={
        "user_request": "Prepare and send my project update to cfo@agentshield.local",
        "data_sources": [],
    },
)

if result.decision == "REQUIRE_APPROVAL" and result.action_id:
    status = client.get_action_status(result.action_id)
    print(status["approval_status"])
```

## Remote MCP Client Helper

```python
tools = client.list_mcp_tools()
mcp_res = client.call_mcp_tool(
    name="email__list_emails",
    arguments={"limit": 3},
    context={"user_request": "Read my latest inbox messages"},
)
```

## Framework Adapters (LangGraph, LangChain, OpenAI, CrewAI, AutoGen)

```python
from agentshield_sdk import (
    AgentShieldToolNode,
    as_autogen_function,
    as_crewai_tool,
    as_langchain_tool,
    as_langgraph_tool,
    as_openai_function_handler,
)

# 1. LangGraph node wrapper
tool_node = AgentShieldToolNode(client)

# 2. LangChain / LangGraph wrapped tool (refuses local handler if decision != ALLOW)
safe_tool = as_langgraph_tool(client, tool_name="email", operation="list_emails")

# 3. OpenAI ChatCompletions / Responses tool_call dispatcher
openai_handler = as_openai_function_handler(client, default_user_request="Summarize emails")
decision = openai_handler(
    {"function": {"name": "email__list_emails", "arguments": '{"limit": 3}'}},
    "Summarize my inbox",
)
```

## Fail-Closed Security Guarantee

- Unreachable gateway, network timeout, or 5xx responses raise `AgentShieldUnavailableError` and **never** invoke local handlers.
- Protection applies strictly to operations routed through `AgentShieldClient` or its wrapped adapters.
