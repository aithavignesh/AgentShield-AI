"""Remote MCP Server HTTP endpoints (Streamable HTTP + OAuth Resource Discovery)."""

from collections import deque
import json
from typing import Any, Deque, Dict, Optional
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api.deps import limiter
from app.api.gateway_v2 import _authenticate_external_agent
from app.core.config import get_settings
from app.database.session import get_db
from app.mcp.server import (
    MCP_PROTOCOL_VERSION,
    SUPPORTED_MCP_VERSIONS,
    handle_mcp_jsonrpc,
)

router = APIRouter(tags=["Remote MCP Server"])

_CLOSED_MCP_SESSIONS: Deque[str] = deque(maxlen=2048)


def _prefers_sse(accept_header: Optional[str]) -> bool:
    if not accept_header:
        return False
    lower = accept_header.lower()
    return "text/event-stream" in lower and "application/json" not in lower


def _sse_jsonrpc_response(
    payload: Any,
    *,
    session_id: str,
    protocol_version: str,
) -> Response:
    body = f"event: message\ndata: {json.dumps(payload, default=str)}\n\n"
    return Response(
        content=body,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Mcp-Session-Id": session_id,
            "MCP-Protocol-Version": protocol_version,
        },
    )


@router.get("/.well-known/oauth-protected-resource")
@router.get("/.well-known/oauth-protected-resource/mcp")
def oauth_protected_resource_metadata(request: Request):
    """RFC 9728 OAuth 2.1 Protected Resource Metadata for Remote MCP clients (Claude, ChatGPT, Mistral)."""
    base = str(request.base_url).rstrip("/")
    return {
        "resource": f"{base}/mcp",
        "authorization_servers": [f"{base}/api/auth"],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [
            "mcp:tools:read",
            "mcp:tools:execute",
            "agentshield:gateway",
        ],
        "supported_protocol_versions": SUPPORTED_MCP_VERSIONS,
        "resource_name": f"{get_settings().APP_NAME} Remote MCP Security Gateway",
        "authentication_modes": [
            "Authorization: Bearer <ags_live_... or X-Agent-Token>",
            "X-Agent-API-Key: <ags_live_...>",
            "X-Agent-Token: <short_lived_jwt>",
        ],
    }


@router.get("/mcp")
def mcp_server_info(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    x_organization_id: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    accept: Optional[str] = Header(default=None),
    mcp_session_id: Optional[str] = Header(default=None),
    mcp_protocol_version: Optional[str] = Header(default=None),
):
    """Streamable HTTP discovery / SSE stream / health metadata for Remote MCP connectors."""
    if not any([x_agent_api_key, x_agent_token, authorization]):
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={
                "WWW-Authenticate": (
                    'Bearer realm="agentshield-mcp", '
                    f'resource_metadata="{str(request.base_url).rstrip("/")}/.well-known/oauth-protected-resource"'
                )
            },
            content={
                "error": "authentication_required",
                "detail": "Present an AgentShield API key or short-lived agent token as Bearer, X-Agent-API-Key, or X-Agent-Token.",
            },
        )
    agent = _authenticate_external_agent(
        db, x_agent_api_key, authorization, x_organization_id, x_agent_token
    )
    proto = mcp_protocol_version if mcp_protocol_version in SUPPORTED_MCP_VERSIONS else MCP_PROTOCOL_VERSION
    session_hdr = mcp_session_id or f"mcp-sess-{uuid.uuid4()}"
    if _prefers_sse(accept):
        event_data = json.dumps(
            {
                "jsonrpc": "2.0",
                "method": "notifications/agentshield_ready",
                "params": {
                    "protocolVersion": proto,
                    "agent_id": agent.id,
                    "agent_code": agent.agent_code,
                    "organization_id": agent.organization_id,
                },
            }
        )
        return Response(
            content=f"event: endpoint\ndata: {event_data}\n\n",
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Mcp-Session-Id": session_hdr,
                "MCP-Protocol-Version": proto,
            },
        )

    response.headers["MCP-Protocol-Version"] = proto
    response.headers["Mcp-Session-Id"] = session_hdr
    return {
        "name": f"{get_settings().APP_NAME} Remote MCP Gateway",
        "protocolVersion": proto,
        "supportedProtocolVersions": SUPPORTED_MCP_VERSIONS,
        "transport": "streamable-http",
        "agent_id": agent.id,
        "agent_code": agent.agent_code,
        "organization_id": agent.organization_id,
        "status": "READY",
    }


@router.post("/mcp")
@limiter.limit("120/minute")
async def mcp_jsonrpc_endpoint(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    x_organization_id: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    x_request_timestamp: Optional[str] = Header(default=None),
    x_request_signature: Optional[str] = Header(default=None),
    x_request_id: Optional[str] = Header(default=None),
    mcp_session_id: Optional[str] = Header(default=None),
    mcp_protocol_version: Optional[str] = Header(default=None),
    accept: Optional[str] = Header(default=None),
    user_agent: Optional[str] = Header(default=None),
):
    """Streamable HTTP MCP JSON-RPC 2.0 endpoint enforcing centralized SecurityGateway controls."""
    if not any([x_agent_api_key, x_agent_token, authorization]):
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={
                "WWW-Authenticate": (
                    'Bearer realm="agentshield-mcp", '
                    f'resource_metadata="{str(request.base_url).rstrip("/")}/.well-known/oauth-protected-resource"'
                )
            },
            content={
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32001,
                    "message": "Authentication required for AgentShield Remote MCP Gateway.",
                },
            },
        )

    if mcp_session_id and mcp_session_id in _CLOSED_MCP_SESSIONS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="MCP session was closed; re-initialize a new session.",
        )

    agent = _authenticate_external_agent(
        db, x_agent_api_key, authorization, x_organization_id, x_agent_token
    )
    raw_key = getattr(agent, "_auth_secret_material", None) or x_agent_api_key or (
        authorization.split(" ", 1)[1].strip()
        if authorization and authorization.lower().startswith("bearer ")
        else None
    )

    try:
        body: Any = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Malformed JSON-RPC body: {exc}",
        ) from exc

    proto = mcp_protocol_version if mcp_protocol_version in SUPPORTED_MCP_VERSIONS else MCP_PROTOCOL_VERSION
    session_hdr = mcp_session_id or f"mcp-sess-{uuid.uuid4()}"
    client_ip = request.client.host if request.client else None
    response.headers["Mcp-Session-Id"] = session_hdr
    response.headers["MCP-Protocol-Version"] = proto

    if isinstance(body, list):
        results = [
            handle_mcp_jsonrpc(
                db,
                agent=agent,
                rpc_payload=item if isinstance(item, dict) else {},
                x_request_timestamp=x_request_timestamp,
                x_request_signature=x_request_signature,
                x_request_id=x_request_id,
                raw_api_key=raw_key,
                is_external_traffic=True,
                client_ip=client_ip,
                user_agent=user_agent,
                header_protocol_version=proto,
            )
            for item in body
        ]
        if _prefers_sse(accept):
            return _sse_jsonrpc_response(results, session_id=session_hdr, protocol_version=proto)
        return results

    if not isinstance(body, dict):
        err_obj = {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Expected JSON-RPC object or batch array."},
        }
        return _sse_jsonrpc_response(err_obj, session_id=session_hdr, protocol_version=proto) if _prefers_sse(accept) else err_obj

    result = handle_mcp_jsonrpc(
        db,
        agent=agent,
        rpc_payload=body,
        x_request_timestamp=x_request_timestamp,
        x_request_signature=x_request_signature,
        x_request_id=x_request_id,
        raw_api_key=raw_key,
        is_external_traffic=True,
        client_ip=client_ip,
        user_agent=user_agent,
        header_protocol_version=proto,
    )
    if str(body.get("method") or "") == "initialize":
        negotiated = (result.get("result") or {}).get("protocolVersion") or proto
        response.headers["MCP-Protocol-Version"] = negotiated
        proto = negotiated
    # Notifications without an id may return 202 Accepted cleanly or JSON-RPC result
    if body.get("id") is None and str(body.get("method", "")).startswith("notifications/"):
        return Response(
            status_code=status.HTTP_202_ACCEPTED,
            headers={"Mcp-Session-Id": session_hdr, "MCP-Protocol-Version": proto},
        )
    if _prefers_sse(accept):
        return _sse_jsonrpc_response(result, session_id=session_hdr, protocol_version=proto)
    return result


@router.delete("/mcp")
def mcp_close_session(
    mcp_session_id: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    x_organization_id: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """Explicit MCP session teardown."""
    _authenticate_external_agent(
        db, x_agent_api_key, authorization, x_organization_id, x_agent_token
    )
    if mcp_session_id and mcp_session_id not in _CLOSED_MCP_SESSIONS:
        _CLOSED_MCP_SESSIONS.append(mcp_session_id)
    return {"closed": True, "mcp_session_id": mcp_session_id}
