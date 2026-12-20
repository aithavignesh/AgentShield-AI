"""Framework Integration Adapters for LangChain, LangGraph, CrewAI, and AutoGen.

Protection Boundary:
    Only tool functions explicitly wrapped via these adapters or routed through
    `AgentShieldClient.execute_tool` are protected by AgentShield. Unwrapped arbitrary
    OS/HTTP calls in user code remain outside the gateway's enforcement boundary.
"""

from typing import Any, Callable, Dict, Optional

from agentshield_sdk.client import AgentShieldClient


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
