# AgentShield AI Python SDK (`agentshield-sdk`)

Official Python SDK for routing external AI agent tool actions through the **AgentShield AI 2.0 Universal Runtime Security Gateway**.

## Installation

```powershell
pip install -e ./agentshield_sdk
```

## Quick Start

```python
from agentshield_sdk import AgentShieldClient

client = AgentShieldClient(
    base_url="http://localhost:8000",
    api_key="YOUR_AGENT_API_KEY",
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

print(result.decision)            # ALLOW | BLOCK | REQUIRE_APPROVAL
print(result.approval_request_id) # Approval ID when REQUIRE_APPROVAL
print(result.audit_reference)     # Immutable audit record ID
```

## Fail-Closed Security Guarantee

If the AgentShield gateway is unreachable, times out, or returns a 5xx error, `AgentShieldClient` raises `AgentShieldUnavailableError` and **never falls back** to direct local tool execution.
