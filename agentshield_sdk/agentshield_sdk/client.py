"""Fail-closed Python client for AgentShield AI 2.0 Universal Runtime Security Gateway."""

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any, Callable, Dict, List, Optional, Union
import uuid

import httpx
from pydantic import ValidationError

from agentshield_sdk.exceptions import (
    AgentShieldAuthError,
    AgentShieldBlockedError,
    AgentShieldReplayError,
    AgentShieldUnavailableError,
    AgentShieldValidationError,
)
from agentshield_sdk.models import (
    AgentProfile,
    GatewayDecisionResult,
    GatewayHealth,
    ToolCallContext,
)


class AgentShieldClient:
    """Reusable client routing external AI agent tool calls through AgentShield Gateway.

    Never falls back to local direct tool execution if the gateway is unreachable or times out.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout_seconds: float = 15.0,
        raise_on_block: bool = False,
        sign_requests: bool = False,
        use_short_lived_token: bool = False,
        token_ttl_seconds: int = 300,
        agent_id: Optional[str] = None,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        if not base_url or not base_url.strip():
            raise AgentShieldValidationError("base_url must be a non-empty URL.")
        if not api_key or not api_key.strip():
            raise AgentShieldAuthError("api_key is required to authenticate with AgentShield.")

        self.base_url = base_url.rstrip("/")
        self.api_key = api_key.strip()
        self.timeout_seconds = timeout_seconds
        self.raise_on_block = raise_on_block
        self.sign_requests = sign_requests
        self.use_short_lived_token = use_short_lived_token
        self.token_ttl_seconds = token_ttl_seconds
        self.agent_id = agent_id
        self._short_lived_token: Optional[str] = None
        self._short_lived_token_exp: int = 0
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout_seconds,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "AgentShieldClient":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def mint_short_lived_token(
        self,
        *,
        ttl_seconds: Optional[int] = None,
        scopes: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Exchange the agent API key for a short-lived signed session token."""
        ts = str(datetime.now(timezone.utc).timestamp())
        headers = {
            "X-Agent-API-Key": self.api_key,
            "X-Request-Timestamp": ts,
            "Content-Type": "application/json",
        }
        body: Dict[str, Any] = {"ttl_seconds": ttl_seconds or self.token_ttl_seconds}
        if scopes:
            body["scopes"] = scopes
        data = self._request("POST", "/api/v2/gateway/token", json_body=body, extra_headers=headers)
        self._short_lived_token = data.get("agent_token")
        self._short_lived_token_exp = int(data.get("expires_at") or 0)
        return data

    def _active_auth_secret(self) -> tuple[str, str]:
        if self.use_short_lived_token:
            now_ts = int(datetime.now(timezone.utc).timestamp())
            if not self._short_lived_token or (self._short_lived_token_exp - now_ts) < 15:
                self.mint_short_lived_token()
            if self._short_lived_token:
                return "X-Agent-Token", self._short_lived_token
        return "X-Agent-API-Key", self.api_key

    def _headers(self, *, request_id: Optional[str] = None, payload_hash: Optional[str] = None) -> Dict[str, str]:
        ts = str(datetime.now(timezone.utc).timestamp())
        hdr_name, secret_val = self._active_auth_secret()
        headers = {
            hdr_name: secret_val,
            "X-Request-Timestamp": ts,
            "Content-Type": "application/json",
        }
        if self.sign_requests and request_id and payload_hash:
            sig = hmac.new(
                secret_val.encode("utf-8"),
                f"{ts}:{request_id}:{payload_hash}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            headers["X-Request-Signature"] = f"sha256={sig}"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        json_body: Optional[Dict[str, Any]] = None,
        *,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        try:
            resp = self._client.request(
                method,
                path,
                headers=extra_headers or self._headers(),
                json=json_body,
            )
        except (httpx.TimeoutException, httpx.ConnectError, httpx.NetworkError, httpx.HTTPError) as exc:
            raise AgentShieldUnavailableError(
                f"AgentShield gateway unavailable (fail-closed, execution denied): {exc}"
            ) from exc

        if resp.status_code in {401, 403}:
            detail = self._extract_detail(resp)
            raise AgentShieldAuthError(f"Gateway authentication/authorization failed: {detail}")
        if resp.status_code == 409:
            detail = self._extract_detail(resp)
            raise AgentShieldReplayError(f"Gateway replay protection rejected request: {detail}")
        if resp.status_code == 422 or resp.status_code == 400:
            detail = self._extract_detail(resp)
            raise AgentShieldValidationError(f"Gateway rejected invalid payload: {detail}")
        if resp.status_code >= 500:
            raise AgentShieldUnavailableError(
                f"Gateway returned server error {resp.status_code} (fail-closed)."
            )
        resp.raise_for_status()
        return resp.json()

    @staticmethod
    def _extract_detail(resp: httpx.Response) -> str:
        try:
            data = resp.json()
            return str(data.get("detail", resp.text))
        except Exception:
            return resp.text

    def health(self) -> GatewayHealth:
        data = self._request("GET", "/api/v2/gateway/health")
        return GatewayHealth(**data)

    def get_agent(self, agent_id: str) -> AgentProfile:
        data = self._request("GET", f"/api/v2/gateway/agent/{agent_id}")
        return AgentProfile(**data)

    def get_action_status(self, action_id: str) -> Dict[str, Any]:
        """Poll human approval and post-approval execution state for a queued action_id or tool_call_id."""
        if not action_id or not action_id.strip():
            raise AgentShieldValidationError("action_id cannot be empty.")
        return self._request("GET", f"/api/v2/gateway/tool-call/{action_id.strip()}/status")

    def list_mcp_tools(self) -> List[Dict[str, Any]]:
        """Discover permitted tools from the AgentShield Remote MCP endpoint (`POST /mcp`)."""
        res = self._request(
            "POST",
            "/mcp",
            json_body={"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "tools/list", "params": {}},
        )
        if "error" in res:
            raise AgentShieldValidationError(str(res["error"].get("message", "MCP tools/list failed.")))
        return list((res.get("result") or {}).get("tools") or [])

    def call_mcp_tool(
        self,
        *,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        context: Optional[Union[ToolCallContext, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Invoke a protected tool via the AgentShield Remote MCP (`POST /mcp`) endpoint."""
        if not name or not name.strip():
            raise AgentShieldValidationError("MCP tool name cannot be empty.")
        args_payload = dict(arguments or {})
        if context is not None:
            ctx = context if isinstance(context, ToolCallContext) else ToolCallContext(**context)
            args_payload["_agentshield"] = ctx.model_dump()
        res = self._request(
            "POST",
            "/mcp",
            json_body={
                "jsonrpc": "2.0",
                "id": str(uuid.uuid4()),
                "method": "tools/call",
                "params": {"name": name.strip(), "arguments": args_payload},
            },
        )
        if "error" in res:
            raise AgentShieldValidationError(str(res["error"].get("message", "MCP tools/call failed.")))
        return dict(res.get("result") or {})

    def execute_tool(
        self,
        *,
        tool_name: str,
        arguments: Dict[str, Any],
        context: Union[ToolCallContext, Dict[str, Any]],
        operation: Optional[str] = None,
        request_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> GatewayDecisionResult:
        """Submit a proposed tool action to AgentShield for enforcement and controlled execution."""
        return self._submit_tool_action(
            endpoint="/api/v2/gateway/tool-call",
            tool_name=tool_name,
            operation=operation,
            arguments=arguments,
            context=context,
            request_id=request_id,
            idempotency_key=idempotency_key,
        )

    def evaluate_tool(
        self,
        *,
        tool_name: str,
        arguments: Dict[str, Any],
        context: Union[ToolCallContext, Dict[str, Any]],
        operation: Optional[str] = None,
        request_id: Optional[str] = None,
    ) -> GatewayDecisionResult:
        """Dry-run preflight security evaluation without executing the tool adapter."""
        return self._submit_tool_action(
            endpoint="/api/v2/gateway/evaluate",
            tool_name=tool_name,
            operation=operation,
            arguments=arguments,
            context=context,
            request_id=request_id,
            idempotency_key=None,
        )

    def _submit_tool_action(
        self,
        *,
        endpoint: str,
        tool_name: str,
        operation: Optional[str],
        arguments: Dict[str, Any],
        context: Union[ToolCallContext, Dict[str, Any]],
        request_id: Optional[str],
        idempotency_key: Optional[str],
    ) -> GatewayDecisionResult:
        if not tool_name or not tool_name.strip():
            raise AgentShieldValidationError("tool_name cannot be empty.")

        try:
            ctx = (
                context
                if isinstance(context, ToolCallContext)
                else ToolCallContext(**context)
            )
        except ValidationError as exc:
            raise AgentShieldValidationError(f"Invalid context: {exc}") from exc

        req_id = request_id or str(uuid.uuid4())
        req_payload = {
            "request_id": req_id,
            "idempotency_key": idempotency_key,
            "tool_name": tool_name.strip(),
            "operation": operation,
            "arguments": arguments or {},
            "context": ctx.model_dump(),
        }

        extra_headers = None
        if self.sign_requests and self.agent_id:
            canon = json.dumps(
                {
                    "tool_name": tool_name.strip(),
                    "operation": operation or tool_name.strip(),
                    "arguments": arguments or {},
                    "policy_version": 1,
                    "agent_id": self.agent_id,
                },
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            )
            req_hash = hashlib.sha256(canon.encode("utf-8")).hexdigest()
            extra_headers = self._headers(request_id=req_id, payload_hash=req_hash)

        raw = self._request("POST", endpoint, json_body=req_payload, extra_headers=extra_headers)
        result = GatewayDecisionResult(**raw)

        if self.raise_on_block and result.is_blocked:
            raise AgentShieldBlockedError(
                f"Tool '{tool_name}' blocked by AgentShield: {result.reason}",
                result=result,
            )
        return result

    @classmethod
    def register_agent(
        cls,
        *,
        base_url: str,
        user_jwt: str,
        name: str,
        description: str = "",
        registered_tools: Optional[List[str]] = None,
        allowed_operations: Optional[List[str]] = None,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> Dict[str, Any]:
        """Register an external agent using a user's JWT and return creation payload including one-time api_key."""
        try:
            with httpx.Client(base_url=base_url.rstrip("/"), timeout=15.0, transport=transport) as c:
                resp = c.post(
                    "/api/v2/gateway/register-agent",
                    headers={"Authorization": f"Bearer {user_jwt}", "Content-Type": "application/json"},
                    json={
                        "name": name,
                        "description": description,
                        "registered_tools": registered_tools or ["email", "file_manager", "database", "web_search"],
                        "allowed_operations": allowed_operations or [],
                    },
                )
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPError as exc:
            raise AgentShieldUnavailableError(f"Agent registration failed: {exc}") from exc

    def scan_tool_output(
        self,
        *,
        tool_name: str,
        output_text: str,
        source_type: str = "TOOL_OUTPUT",
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Scan retrieved tool outputs for embedded prompt injections or sensitive leaks before reasoning."""
        return self._request(
            "POST",
            "/api/v2/gateway/scan-tool-output",
            json_body={
                "tool_name": tool_name,
                "output_text": output_text,
                "source_type": source_type,
                "session_id": session_id,
            },
        )

    def request_handoff(
        self,
        *,
        target_agent_id: str,
        user_request: str,
        tool_name: str,
        operation: Optional[str] = None,
        arguments: Optional[Dict[str, Any]] = None,
        parent_provenance_ids: Optional[List[str]] = None,
        influencing_text: str = "",
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Request a gateway-enforced multi-agent delegation handoff to target_agent_id."""
        return self._request(
            "POST",
            "/api/v2/gateway/agent-handoff",
            json_body={
                "target_agent_id": target_agent_id,
                "user_request": user_request,
                "tool_name": tool_name,
                "operation": operation,
                "arguments": arguments or {},
                "parent_provenance_ids": parent_provenance_ids or [],
                "influencing_text": influencing_text,
                "session_id": session_id,
            },
        )

    def guard_callable(
        self,
        *,
        tool_name: str,
        operation: Optional[str] = None,
        local_handler: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> Callable[[Dict[str, Any], Union[ToolCallContext, Dict[str, Any]]], GatewayDecisionResult]:
        """Wrap an external tool invocation so it only runs after gateway ALLOW authorization."""

        def _guarded(
            arguments: Dict[str, Any],
            context: Union[ToolCallContext, Dict[str, Any]],
        ) -> GatewayDecisionResult:
            decision = self.evaluate_tool(
                tool_name=tool_name,
                operation=operation,
                arguments=arguments,
                context=context,
            )
            if decision.is_allowed and local_handler is not None:
                output = local_handler(decision.arguments)
                decision.executed = True
                decision.execution_result = (
                    output if isinstance(output, dict) else {"output": output}
                )
            return decision

        return _guarded
