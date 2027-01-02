"""Framework & Platform Integration Adapters for LangChain, LangGraph, OpenAI, CrewAI, and AutoGen.

Protection Boundary:
    Only tool functions explicitly wrapped via these adapters or routed through
    `AgentShieldClient.execute_tool` are protected by AgentShield. Unwrapped arbitrary
    OS/HTTP calls in user code remain outside the gateway's enforcement boundary.
"""

import json
from typing import Any, Callable, Dict, List, Optional

from agentshield_sdk.client import AgentShieldClient
from agentshield_sdk.exceptions import AgentShieldValidationError


def make_guarded_executor(
    client: AgentShieldClient,
    *,
    tool_name: str,
    operation: Optional[str] = None,
    local_handler: Optional[Callable[[Dict[str, Any]], Any]] = None,
) -> Callable[..., Dict[str, Any]]:
    """Create a fail-closed guarded callable usable across LangChain, LangGraph, CrewAI, and AutoGen."""

    guarded = client.guard_callable(
        tool_name=tool_name,
        operation=operation,
        local_handler=local_handler,
    )

    def _run(user_request: str, influencing_text: str = "", **arguments: Any) -> Dict[str, Any]:
        result = guarded(
            arguments,
            {"user_request": user_request, "influencing_text": influencing_text},
        )
        return result.model_dump()

    _run.__name__ = f"agentshield_{tool_name}_{operation or 'exec'}"
    _run.__doc__ = f"AgentShield-guarded {tool_name}.{operation or tool_name} executor."
    return _run


def as_langchain_tool(
    client: AgentShieldClient,
    *,
    tool_name: str,
    operation: Optional[str] = None,
    description: str = "",
    local_handler: Optional[Callable[[Dict[str, Any]], Any]] = None,
) -> Any:
    """Wrap as a LangChain StructuredTool if langchain_core is installed, else return guarded callable."""
    fn = make_guarded_executor(client, tool_name=tool_name, operation=operation, local_handler=local_handler)
    try:
        from langchain_core.tools import StructuredTool

        return StructuredTool.from_function(
            func=fn,
            name=fn.__name__,
            description=description or fn.__doc__ or tool_name,
        )
    except ImportError:
        return fn


def as_langgraph_tool(
    client: AgentShieldClient,
    *,
    tool_name: str,
    operation: Optional[str] = None,
    description: str = "",
    local_handler: Optional[Callable[[Dict[str, Any]], Any]] = None,
) -> Any:
    """Wrap a tool for LangGraph workflows; never executes local_handler unless gateway returns ALLOW."""
    return as_langchain_tool(
        client,
        tool_name=tool_name,
        operation=operation,
        description=description or f"LangGraph AgentShield-enforced {tool_name}.{operation or tool_name}",
        local_handler=local_handler,
    )


class AgentShieldToolNode:
    """Fail-closed LangGraph node intercepting proposed `tool_calls` via AgentShield Gateway."""

    def __init__(
        self,
        client: AgentShieldClient,
        handlers: Optional[Dict[str, Callable[[Dict[str, Any]], Any]]] = None,
    ) -> None:
        self.client = client
        self.handlers = dict(handlers or {})

    def __call__(self, state: Dict[str, Any]) -> Dict[str, Any]:
        user_request = str(state.get("user_request") or "LangGraph tool invocation")
        influencing_text = str(state.get("influencing_text") or "")
        tool_calls = list(state.get("tool_calls") or [])
        results: List[Dict[str, Any]] = []

        for tc in tool_calls:
            name = str(tc.get("name") or tc.get("tool_name") or "").strip()
            args = tc.get("args") if "args" in tc else tc.get("arguments", {})
            handler = self.handlers.get(name)
            if handler is not None:
                res = self.client.guard_callable(
                    tool_name=name, local_handler=handler
                )(args or {}, {"user_request": user_request, "influencing_text": influencing_text})
            else:
                res = self.client.execute_tool(
                    tool_name=name,
                    arguments=args or {},
                    context={"user_request": user_request, "influencing_text": influencing_text},
                )
            results.append(res.model_dump())

        return {**state, "tool_results": results}


def as_openai_function_handler(
    client: AgentShieldClient,
    *,
    handlers: Optional[Dict[str, Callable[[Dict[str, Any]], Any]]] = None,
    default_user_request: str = "OpenAI tool execution",
) -> Callable[[Dict[str, Any], Optional[str], Optional[str]], Dict[str, Any]]:
    """Create a fail-closed dispatcher for OpenAI ChatCompletions/Responses `tool_calls` objects."""
    registered = dict(handlers or {})

    def _dispatch(
        tool_call: Dict[str, Any],
        user_request: Optional[str] = None,
        influencing_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        fn_obj = tool_call.get("function") if isinstance(tool_call.get("function"), dict) else tool_call
        raw_name = str(fn_obj.get("name") or "").strip()
        if not raw_name:
            raise AgentShieldValidationError("OpenAI tool_call missing function name.")
        raw_args = fn_obj.get("arguments", {})
        if isinstance(raw_args, str):
            try:
                parsed_args = json.loads(raw_args) if raw_args.strip() else {}
            except json.JSONDecodeError as exc:
                raise AgentShieldValidationError(f"Invalid JSON in OpenAI tool arguments: {exc}") from exc
        else:
            parsed_args = dict(raw_args or {})

        ctx = {
            "user_request": user_request or default_user_request,
            "influencing_text": influencing_text or "",
        }
        handler = registered.get(raw_name)
        if handler is not None:
            decision = client.guard_callable(tool_name=raw_name, local_handler=handler)(
                parsed_args, ctx
            )
        else:
            decision = client.execute_tool(
                tool_name=raw_name, arguments=parsed_args, context=ctx
            )
        return decision.model_dump()

    return _dispatch


def as_crewai_tool(
    client: AgentShieldClient,
    *,
    tool_name: str,
    operation: Optional[str] = None,
    local_handler: Optional[Callable[[Dict[str, Any]], Any]] = None,
) -> Callable[..., Dict[str, Any]]:
    """Return a CrewAI-compatible guarded tool callable (works directly or inside @tool wrappers)."""
    return make_guarded_executor(client, tool_name=tool_name, operation=operation, local_handler=local_handler)


def as_autogen_function(
    client: AgentShieldClient,
    *,
    tool_name: str,
    operation: Optional[str] = None,
    local_handler: Optional[Callable[[Dict[str, Any]], Any]] = None,
) -> Callable[..., Dict[str, Any]]:
    """Return an AutoGen register_for_execution-compatible guarded Python function."""
    return make_guarded_executor(client, tool_name=tool_name, operation=operation, local_handler=local_handler)
