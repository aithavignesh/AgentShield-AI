"""Fail-closed Python client for AgentShield AI 2.0 Universal Runtime Security Gateway."""

from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Union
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

    def _headers(self) -> Dict[str, str]:
        return {
            "X-Agent-API-Key": self.api_key,
            "X-Request-Timestamp": str(datetime.now(timezone.utc).timestamp()),
            "Content-Type": "application/json",
        }

    def _request(
        self,
        method: str,
        path: str,
        json_body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        try:
            resp = self._client.request(
                method,
                path,
                headers=self._headers(),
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

        req_payload = {
            "request_id": request_id or str(uuid.uuid4()),
            "idempotency_key": idempotency_key,
            "tool_name": tool_name.strip(),
            "operation": operation,
            "arguments": arguments or {},
            "context": ctx.model_dump(),
        }

        raw = self._request("POST", endpoint, json_body=req_payload)
        result = GatewayDecisionResult(**raw)

        if self.raise_on_block and result.is_blocked:
            raise AgentShieldBlockedError(
                f"Tool '{tool_name}' blocked by AgentShield: {result.reason}",
                result=result,
            )
        return result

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
