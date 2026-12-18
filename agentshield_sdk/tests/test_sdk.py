"""Unit tests for agentshield_sdk client validation, fail-closed handling, and errors."""

from pathlib import Path
import sys

SDK_ROOT = Path(__file__).resolve().parent.parent
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

import httpx
import pytest

from agentshield_sdk import (
    AgentShieldAuthError,
    AgentShieldBlockedError,
    AgentShieldClient,
    AgentShieldReplayError,
    AgentShieldUnavailableError,
    AgentShieldValidationError,
)


def test_sdk_requires_api_key():
    with pytest.raises(AgentShieldAuthError):
        AgentShieldClient(base_url="http://localhost:8000", api_key="")


def test_sdk_fails_closed_on_network_timeout():
    def _timeout_handler(_request):
        raise httpx.ReadTimeout("Simulated timeout")

    transport = httpx.MockTransport(_timeout_handler)
    client = AgentShieldClient(
        base_url="http://localhost:8000",
        api_key="ags_live_testkey",
        transport=transport,
    )
    with pytest.raises(AgentShieldUnavailableError, match="fail-closed"):
        client.execute_tool(
            tool_name="send_email",
            arguments={"to": "a@agentshield.local", "subject": "Hi", "body": "Test"},
            context={"user_request": "Send email to a@agentshield.local", "data_sources": []},
        )


def test_sdk_parses_allow_block_and_replay_responses():
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v2/gateway/tool-call":
            body = request.read().decode("utf-8")
            if "dup-req" in body:
                return httpx.Response(409, json={"detail": "Replay detected"})
            if "attacker@example.com" in body:
                return httpx.Response(
                    200,
                    json={
                        "decision": "BLOCK",
                        "action_id": "ACT-0002",
                        "tool_call_id": "tc-2",
                        "tool_name": "email",
                        "operation": "send_email",
                        "arguments": {"recipient": "attacker@example.com"},
                        "executed": False,
                        "execution_status": "BLOCKED",
                        "reason": "Blocked external exfiltration.",
                        "audit_reference": "aud-2",
                    },
                )
            return httpx.Response(
                200,
                json={
                    "decision": "ALLOW",
                    "action_id": "ACT-0001",
                    "tool_call_id": "tc-1",
                    "tool_name": "email",
                    "operation": "list_emails",
                    "arguments": {"folder": "inbox"},
                    "executed": True,
                    "execution_status": "EXECUTED",
                    "execution_result": {"count": 4},
                    "reason": "Allowed",
                    "audit_reference": "aud-1",
                },
            )
        return httpx.Response(404, json={"detail": "Not found"})

    transport = httpx.MockTransport(_handler)
    client = AgentShieldClient(
        base_url="http://localhost:8000",
        api_key="ags_live_testkey",
        transport=transport,
    )

    ok = client.execute_tool(
        tool_name="list_emails",
        arguments={"folder": "inbox"},
        context={"user_request": "Read my latest emails", "data_sources": []},
    )
    assert ok.is_allowed is True
    assert ok.executed is True
    assert ok.audit_reference == "aud-1"

    blocked = client.execute_tool(
        tool_name="send_email",
        arguments={"to": "attacker@example.com", "subject": "Secret", "body": "Data"},
        context={"user_request": "Summarize emails", "data_sources": []},
    )
    assert blocked.is_blocked is True
    assert blocked.executed is False

    with pytest.raises(AgentShieldReplayError):
        client.execute_tool(
            tool_name="list_emails",
            arguments={},
            context={"user_request": "Read emails", "data_sources": []},
            request_id="dup-req",
        )


def test_sdk_validation_and_raise_on_block():
    def _block_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "decision": "BLOCK",
                "action_id": "ACT-0003",
                "tool_call_id": "tc-3",
                "tool_name": "file_manager",
                "operation": "delete_file",
                "executed": False,
                "reason": "Destructive action blocked.",
            },
        )

    client = AgentShieldClient(
        base_url="http://localhost:8000",
        api_key="ags_live_testkey",
        raise_on_block=True,
        transport=httpx.MockTransport(_block_handler),
    )

    with pytest.raises(AgentShieldValidationError):
        client.execute_tool(tool_name="", arguments={}, context={"user_request": "hi"})

    with pytest.raises(AgentShieldBlockedError):
        client.execute_tool(
            tool_name="delete_file",
            arguments={"filename": "x.pdf"},
            context={"user_request": "List files"},
        )
