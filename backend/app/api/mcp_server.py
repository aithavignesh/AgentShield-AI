"""Remote MCP Server HTTP endpoints (Streamable HTTP + OAuth Resource Discovery)."""

import json
from typing import Any, Dict, Optional
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api.deps import limiter
from app.api.gateway_v2 import _authenticate_external_agent
from app.core.config import get_settings
from app.database.session import get_db
from app.mcp.server import MCP_PROTOCOL_VERSION, handle_mcp_jsonrpc

router = APIRouter(tags=["Remote MCP Server"])


@router.get("/.well-known/oauth-protected-resource")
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
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    x_organization_id: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """Streamable HTTP discovery / health metadata for Remote MCP connectors."""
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
    return {
        "name": f"{get_settings().APP_NAME} Remote MCP Gateway",
        "protocolVersion": MCP_PROTOCOL_VERSION,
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

    session_hdr = mcp_session_id or f"mcp-sess-{uuid.uuid4()}"
    response.headers["Mcp-Session-Id"] = session_hdr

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
            )
            for item in body
        ]
        return results

    if not isinstance(body, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Expected JSON-RPC object or batch array."},
        }

    result = handle_mcp_jsonrpc(
        db,
        agent=agent,
        rpc_payload=body,
        x_request_timestamp=x_request_timestamp,
        x_request_signature=x_request_signature,
        x_request_id=x_request_id,
        raw_api_key=raw_key,
    )
    # Notifications without an id may return 202 Accepted cleanly or JSON-RPC result
    if body.get("id") is None and str(body.get("method", "")).startswith("notifications/"):
        return Response(status_code=status.HTTP_202_ACCEPTED, headers={"Mcp-Session-Id": session_hdr})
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
    return {"closed": True, "mcp_session_id": mcp_session_id}
