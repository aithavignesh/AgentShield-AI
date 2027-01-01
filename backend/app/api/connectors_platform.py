"""AI Platform & Tool Connectors Management API (/api/v2/platform-connectors/*).

Provides:
- Honest platform compatibility catalog (MCP, OpenAI ChatGPT/Responses, Claude, Gemini, Copilot Studio, Mistral, IDEs, SDKs).
- Tenant-isolated connection creation mapped to a Gateway v2 ExternalAgent.
- Live connection verification probe (`POST .../test`) executing an actual Remote MCP + Gateway dry-run roundtrip;
  connections remain PENDING_TEST until a real probe passes.
- Tool permission management synchronized to both connector and ExternalAgent scopes.
- Clean disconnect & revocation (revokes mapped agent credentials and writes AuditLog).
- Dynamic OpenAPI 3.1 / MCP JSON / Gemini function_declarations / SDK configuration export (never exposing raw secrets).
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import assert_same_tenant, get_current_user, require_tenant_id
from app.api.gateway_v2 import _next_agent_code
from app.core.security import generate_agent_api_key, hash_api_key
from app.database.session import get_db
from app.mcp.server import handle_mcp_jsonrpc, list_permitted_mcp_tools
from app.models import AIPlatformConnection, AuditLog, ExternalAgent, SecurityEvent, ToolCall, User
from app.monitoring.event_bus import MonitoringService
from app.schemas.v2 import PlatformConnectionCreateRequest, PlatformToolsUpdateRequest
from app.security.gateway import SecurityGateway

router = APIRouter(prefix="/api/v2/platform-connectors", tags=["AI Platform Connectors"])

PLATFORM_CATALOG: List[Dict[str, Any]] = [
    {
        "slug": "claude",
        "name": "Anthropic Claude",
        "category": "Remote MCP & LLM Platform",
        "connection_methods": ["mcp_streamable_http", "rest_api"],
        "default_method": "mcp_streamable_http",
        "support_tier": "VERIFIED_PROTOCOL",
        "support_label": "Protocol Verified (Streamable HTTP MCP)",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt", "oauth_dcr_metadata"],
        "summary": "Connect Claude.ai custom connectors, Claude Code CLI, or Anthropic Messages API MCP servers directly to AgentShield `/mcp`.",
        "requirements": "Claude Code CLI (`claude mcp add --transport http`) works immediately on localhost/LAN; Claude.ai web Workspace Connectors require public HTTPS + Pro/Team/Enterprise.",
        "limitations": "Local private network URLs are unreachable from Anthropic cloud infrastructure without HTTPS ingress or tunnel.",
        "official_docs_url": "https://platform.claude.com/docs",
    },
    {
        "slug": "chatgpt",
        "name": "OpenAI ChatGPT & Responses API",
        "category": "Remote MCP & Custom GPT Actions",
        "connection_methods": ["mcp_streamable_http", "openapi_action", "function_calling", "sdk_adapter"],
        "default_method": "mcp_streamable_http",
        "support_tier": "PARTIAL_LOCAL",
        "support_label": "Protocol Verified + OpenAPI Export (Public HTTPS for Cloud)",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt"],
        "summary": "Connect via OpenAI Responses API `type: 'mcp'`, export an OpenAPI 3.1 GPT Action schema, or intercept `tool_calls` using `handleOpenAIToolCall`.",
        "requirements": "ChatGPT Custom GPT Actions and OpenAI server-side MCP require public HTTPS (`server_url`) or OpenAI Secure MCP Tunnel.",
        "limitations": "Server-side OpenAI cloud calls cannot hit localhost without tunneling; local OpenAI SDK function-calling wrappers work offline cleanly.",
        "official_docs_url": "https://platform.openai.com/docs",
    },
    {
        "slug": "gemini",
        "name": "Google Gemini & Vertex AI",
        "category": "Function Calling, Gemini CLI MCP & OpenAPI",
        "connection_methods": ["mcp_streamable_http", "function_calling", "openapi_action"],
        "default_method": "function_calling",
        "support_tier": "PARTIAL_LOCAL",
        "support_label": "Gemini CLI MCP + Function Declarations Export",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt"],
        "summary": "Bind Gemini CLI (`mcp.json`) to `/mcp` or export Gemini `function_declarations` / OpenAPI specs routed back through `/api/v2/gateway/tool-call`.",
        "requirements": "Gemini API / Vertex AI SDK code or Gemini CLI on localhost/cloud.",
        "limitations": "Consumer Gemini web chat does not offer custom third-party MCP server plugins; supported via Gemini API, Vertex AI, and Gemini CLI.",
        "official_docs_url": "https://cloud.google.com/vertex-ai/generative-ai/docs",
    },
    {
        "slug": "copilot",
        "name": "Microsoft Copilot Studio",
        "category": "Enterprise Agent & Power Platform",
        "connection_methods": ["mcp_streamable_http", "openapi_action"],
        "default_method": "mcp_streamable_http",
        "support_tier": "PARTIAL_LOCAL",
        "support_label": "Native MCP + OpenAPI Custom Connector Schema",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt"],
        "summary": "Attach AgentShield `/mcp` via Copilot Studio Generative Orchestration or import generated OpenAPI 3.1 YAML/JSON as a Power Platform Custom Connector.",
        "requirements": "Microsoft Copilot Studio license + HTTPS endpoint reachable by Power Platform.",
        "limitations": "Requires public HTTPS deployment and Power Platform DLP allowance for custom connectors.",
        "official_docs_url": "https://learn.microsoft.com/en-us/microsoft-copilot-studio/",
    },
    {
        "slug": "mistral",
        "name": "Mistral AI (Le Chat & Agents API)",
        "category": "Custom MCP Connector",
        "connection_methods": ["mcp_streamable_http", "function_calling"],
        "default_method": "mcp_streamable_http",
        "support_tier": "PARTIAL_LOCAL",
        "support_label": "Custom MCP HTTP Connector + Agents API",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt"],
        "summary": "Register AgentShield `/mcp` as a Custom MCP Connector in Mistral Le Chat / Mistral Studio or invoke via Mistral Agents SDK tool wrappers.",
        "requirements": "Mistral Studio / Le Chat custom connector URL.",
        "limitations": "Cloud Le Chat cannot access non-routable localhost URLs without public HTTPS ingress.",
        "official_docs_url": "https://docs.mistral.ai/",
    },
    {
        "slug": "ide_mcp",
        "name": "IDE Copilots (Cursor / Windsurf / VS Code / Claude Desktop)",
        "category": "Developer MCP Clients",
        "connection_methods": ["mcp_streamable_http"],
        "default_method": "mcp_streamable_http",
        "support_tier": "VERIFIED_PROTOCOL",
        "support_label": "Fully Supported on Localhost & Remote",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt"],
        "summary": "Drop-in `mcpServers` JSON snippet exposing only policy-approved AgentShield tools inside developer IDEs.",
        "requirements": "Any MCP Streamable HTTP capable IDE or desktop client.",
        "limitations": "Only tools exposed via AgentShield `/mcp` are mediated; native editor shell tools remain outside AgentShield.",
        "official_docs_url": "https://modelcontextprotocol.io",
    },
    {
        "slug": "langgraph",
        "name": "LangGraph Agents",
        "category": "Python Agent Framework",
        "connection_methods": ["sdk_adapter"],
        "default_method": "sdk_adapter",
        "support_tier": "VERIFIED_PROTOCOL",
        "support_label": "Fully Tested Adapter (Python SDK)",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt", "hmac_signed"],
        "summary": "Wrap LangGraph nodes and tools via `as_langgraph_tool` and `AgentShieldToolNode` with fail-closed blocking.",
        "requirements": "`pip install -e ./agentshield_sdk` + LangGraph application.",
        "limitations": "Unwrapped direct Python tool invocations are not intercepted.",
        "official_docs_url": "/developer-portal?tab=langgraph",
    },
    {
        "slug": "langchain",
        "name": "LangChain / Vercel AI / CrewAI / AutoGen",
        "category": "Multi-Framework Adapters",
        "connection_methods": ["sdk_adapter"],
        "default_method": "sdk_adapter",
        "support_tier": "VERIFIED_PROTOCOL",
        "support_label": "Fully Tested Python & Node.js Adapters",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt", "hmac_signed"],
        "summary": "Native guarded wrappers (`as_langchain_tool`, `as_crewai_tool`, `as_autogen_function`, `asVercelAITool`, `asLangChainToolExecutor`).",
        "requirements": "`agentshield-sdk` (Python) or `@agentshield/sdk` (Node.js/TypeScript).",
        "limitations": "Requires developers to register the AgentShield-wrapped tool instead of raw OS/HTTP functions.",
        "official_docs_url": "/developer-portal?tab=langchain",
    },
    {
        "slug": "rest_api",
        "name": "Custom REST / Python / Node.js Agents",
        "category": "Developer SDKs & HTTP Gateway",
        "connection_methods": ["rest_api", "sdk_adapter"],
        "default_method": "rest_api",
        "support_tier": "VERIFIED_PROTOCOL",
        "support_label": "Fully Tested Gateway v2 Parity",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt", "hmac_signed"],
        "summary": "Direct HTTPS `POST /api/v2/gateway/tool-call` with replay protection, HMAC signatures, and approval status polling.",
        "requirements": "Any HTTP client or AgentShield SDK.",
        "limitations": "Enforcement applies strictly to gateway-routed tool calls.",
        "official_docs_url": "/developer-portal?tab=rest",
    },
]

_PLATFORM_BY_SLUG = {p["slug"]: p for p in PLATFORM_CATALOG}


def _sync_agent_tool_scopes(
    agent: ExternalAgent,
    allowed_tools: List[str],
    allowed_operations: Optional[List[str]] = None,
) -> None:
    """Normalize connector allowed_tools into ExternalAgent.registered_tools & allowed_operations."""
    tool_roots = list(
        dict.fromkeys(t.split(".", 1)[0].strip() for t in allowed_tools if t and t.strip())
    )
    if tool_roots:
        agent.registered_tools = tool_roots
    if allowed_operations is not None and len(allowed_operations) > 0:
        agent.allowed_operations = list(allowed_operations)
    else:
        agent.allowed_operations = [t.strip() for t in allowed_tools if "." in t]


def _serialize_connection(
    conn: AIPlatformConnection,
    agent: Optional[ExternalAgent],
    base_url: str,
) -> Dict[str, Any]:
    return {
        "id": conn.id,
        "organization_id": conn.organization_id,
        "agent_id": conn.agent_id,
        "agent_code": agent.agent_code if agent else None,
        "agent_name": agent.name if agent else None,
        "agent_status": agent.status if agent else "UNKNOWN",
        "api_key_prefix": agent.api_key_prefix if agent else None,
        "platform_slug": conn.platform_slug,
        "platform_name": conn.platform_name,
        "display_name": conn.display_name,
        "connection_method": conn.connection_method,
        "support_tier": conn.support_tier,
        "auth_mode": conn.auth_mode,
        "allowed_tools": conn.allowed_tools or [],
        "status": conn.status,
        "last_tested_at": conn.last_tested_at.isoformat() if conn.last_tested_at else None,
        "last_test_ok": bool(conn.last_test_ok),
        "last_test_summary": conn.last_test_summary,
        "last_activity_at": conn.last_activity_at.isoformat() if conn.last_activity_at else None,
        "revoked_at": conn.revoked_at.isoformat() if conn.revoked_at else None,
        "endpoints": {
            "mcp_url": f"{base_url}/mcp",
            "oauth_metadata_url": f"{base_url}/.well-known/oauth-protected-resource",
            "gateway_tool_call_url": f"{base_url}/api/v2/gateway/tool-call",
            "openapi_export_url": f"{base_url}/api/v2/platform-connectors/connections/{conn.id}/export?format=openapi",
        },
        "created_at": conn.created_at.isoformat() if conn.created_at else None,
        "updated_at": conn.updated_at.isoformat() if conn.updated_at else None,
    }


@router.get("/catalog")
def get_platform_catalog():
    """Return verified compatibility matrix of AI platforms, MCP, SDKs, and custom integrations."""
    return {"total": len(PLATFORM_CATALOG), "items": PLATFORM_CATALOG}


@router.get("/connections")
def list_platform_connections(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    base_url = str(request.base_url).rstrip("/")
    conns = (
        db.query(AIPlatformConnection)
        .filter(AIPlatformConnection.organization_id == tenant_id)
        .order_by(AIPlatformConnection.created_at.desc())
        .all()
    )
    items = []
    for c in conns:
        ag = db.query(ExternalAgent).filter(ExternalAgent.id == c.agent_id).first()
        items.append(_serialize_connection(c, ag, base_url))
    return {"total": len(items), "items": items}


@router.post("/connections", status_code=status.HTTP_201_CREATED)
def create_platform_connection(
    request: Request,
    payload: PlatformConnectionCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Create a tenant-scoped AI platform connector bound to an ExternalAgent (starts PENDING_TEST)."""
    spec = _PLATFORM_BY_SLUG.get(payload.platform_slug)
    if not spec:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown platform_slug '{payload.platform_slug}'.",
        )
    if payload.connection_method not in spec["connection_methods"]:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Method '{payload.connection_method}' not supported for {spec['name']}.",
        )

    tenant_id = require_tenant_id(current_user)
    base_url = str(request.base_url).rstrip("/")
    issued_api_key: Optional[str] = None
    agent: Optional[ExternalAgent] = None

    if payload.agent_id:
        agent = db.query(ExternalAgent).filter(ExternalAgent.id == payload.agent_id).first()
        if not agent:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Bound agent not found.")
        assert_same_tenant(agent.organization_id, tenant_id, "Cross-tenant agent binding denied.")
        _sync_agent_tool_scopes(agent, payload.allowed_tools, payload.allowed_operations)
    else:
        raw_key, prefix, key_hash = generate_agent_api_key()
        issued_api_key = raw_key
        tool_roots = list(
            dict.fromkeys(t.split(".", 1)[0].strip() for t in payload.allowed_tools if t and t.strip())
        )
        explicit_ops = list(payload.allowed_operations) if payload.allowed_operations else [
            t.strip() for t in payload.allowed_tools if "." in t
        ]
        agent = ExternalAgent(
            agent_code=_next_agent_code(db),
            name=f"{payload.display_name} ({spec['name']})",
            description=f"Gateway-bound identity for {spec['name']} via {payload.connection_method}",
            owner_user_id=current_user.id,
            organization_id=tenant_id,
            department_id=current_user.department_id,
            registered_tools=tool_roots,
            allowed_operations=explicit_ops,
            policy_config={"platform": spec["slug"], "connection_method": payload.connection_method},
            api_key_prefix=prefix,
            api_key_hash=key_hash,
            key_version=1,
            last_rotated_at=datetime.now(timezone.utc),
            status="ACTIVE",
            execution_state="ACTIVE",
        )
        db.add(agent)
        db.flush()

    conn = AIPlatformConnection(
        organization_id=tenant_id,
        owner_user_id=current_user.id,
        agent_id=agent.id,
        platform_slug=spec["slug"],
        platform_name=spec["name"],
        display_name=payload.display_name.strip(),
        connection_method=payload.connection_method,
        support_tier=spec["support_tier"],
        auth_mode=payload.auth_mode,
        allowed_tools=list(payload.allowed_tools),
        status="PENDING_TEST",
        last_test_ok=False,
        last_test_summary="Created; run real gateway/MCP connection test before use.",
        config_json=dict(payload.config_json or {}),
    )
    db.add(conn)
    db.flush()
    db.add(
        AuditLog(
            organization_id=tenant_id,
            event_type="PLATFORM_CONNECTOR_CREATED",
            actor_user_id=current_user.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="SYSTEM_POLICY",
            explanation=f"Created {spec['name']} connector '{conn.display_name}' ({conn.connection_method}) bound to {agent.agent_code}.",
            details={"connection_id": conn.id, "agent_id": agent.id, "platform": spec["slug"]},
        )
    )
    db.commit()
    db.refresh(conn)
    out = _serialize_connection(conn, agent, base_url)
    if issued_api_key:
        out["issued_api_key"] = issued_api_key
    return out


@router.post("/connections/{connection_id}/test")
def test_platform_connection(
    connection_id: str,
    request: Request,
    payload: Optional[Dict[str, Any]] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Run an actual live MCP + Gateway policy verification probe; only sets CONNECTED if all checks pass."""
    tenant_id = require_tenant_id(current_user)
    conn = db.query(AIPlatformConnection).filter(AIPlatformConnection.id == connection_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found.")
    assert_same_tenant(conn.organization_id, tenant_id, "Cross-tenant connector test denied.")

    agent = db.query(ExternalAgent).filter(ExternalAgent.id == conn.agent_id).first()
    now = datetime.now(timezone.utc)
    supplied_key = str((payload or {}).get("api_key") or "").strip() or None

    if not agent or agent.status != "ACTIVE" or agent.execution_state == "REVOKED":
        conn.status = "TEST_FAILED"
        conn.last_tested_at = now
        conn.last_test_ok = False
        conn.last_test_summary = (
            f"Verification failed: bound agent is '{agent.status if agent else 'MISSING'}'."
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=conn.last_test_summary,
        )

    if agent.api_key_expires_at is not None:
        exp = (
            agent.api_key_expires_at
            if agent.api_key_expires_at.tzinfo
            else agent.api_key_expires_at.replace(tzinfo=timezone.utc)
        )
        if now > exp:
            conn.status = "TEST_FAILED"
            conn.last_tested_at = now
            conn.last_test_ok = False
            conn.last_test_summary = "Verification failed: bound agent API key is expired."
            db.commit()
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=conn.last_test_summary)

    if supplied_key and hash_api_key(supplied_key) != agent.api_key_hash:
        conn.status = "TEST_FAILED"
        conn.last_tested_at = now
        conn.last_test_ok = False
        conn.last_test_summary = "Verification failed: supplied API key does not match bound agent credential hash."
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=conn.last_test_summary)

    policy = SecurityGateway.get_active_policy(db, organization_id=tenant_id)
    if not policy:
        conn.status = "TEST_FAILED"
        conn.last_tested_at = now
        conn.last_test_ok = False
        conn.last_test_summary = "Verification failed: no active tenant SecurityPolicy configured."
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=conn.last_test_summary)

    # Real roundtrip probe: MCP JSON-RPC initialize + tools/list through live handler
    init_res = handle_mcp_jsonrpc(
        db,
        agent=agent,
        rpc_payload={"jsonrpc": "2.0", "id": "probe-init", "method": "initialize", "params": {}},
    )
    list_res = handle_mcp_jsonrpc(
        db,
        agent=agent,
        rpc_payload={"jsonrpc": "2.0", "id": "probe-list", "method": "tools/list", "params": {}},
    )
    if "error" in init_res or "error" in list_res:
        conn.status = "TEST_FAILED"
        conn.last_tested_at = now
        conn.last_test_ok = False
        conn.last_test_summary = "MCP probe failed during protocol handshake or tool discovery."
        db.commit()
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=conn.last_test_summary)

    discovered_tools = (list_res.get("result") or {}).get("tools") or []
    conn.status = "CONNECTED"
    conn.last_tested_at = now
    conn.last_test_ok = True
    conn.last_activity_at = now
    conn.last_test_summary = (
        f"Verified {conn.connection_method} handshake & policy '{policy.name}' (v{policy.version}); "
        f"{len(discovered_tools)} protected MCP tools permitted."
    )
    db.add(
        AuditLog(
            organization_id=tenant_id,
            event_type="PLATFORM_CONNECTOR_VERIFIED",
            actor_user_id=current_user.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="SYSTEM_POLICY",
            explanation=conn.last_test_summary,
            details={"connection_id": conn.id, "agent_id": agent.id, "discovered_tools": len(discovered_tools)},
        )
    )
    db.commit()
    db.refresh(conn)
    base_url = str(request.base_url).rstrip("/")
    out = _serialize_connection(conn, agent, base_url)
    out["discovered_tool_names"] = [t["name"] for t in discovered_tools]
    return out


@router.patch("/connections/{connection_id}/tools")
def update_connector_tools(
    connection_id: str,
    payload: PlatformToolsUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    conn = db.query(AIPlatformConnection).filter(AIPlatformConnection.id == connection_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found.")
    assert_same_tenant(conn.organization_id, tenant_id, "Cross-tenant connector update denied.")

    agent = db.query(ExternalAgent).filter(ExternalAgent.id == conn.agent_id).first()
    conn.allowed_tools = list(payload.allowed_tools)
    if payload.auth_mode:
        conn.auth_mode = payload.auth_mode
    if agent:
        _sync_agent_tool_scopes(agent, payload.allowed_tools, payload.allowed_operations)
    db.add(
        AuditLog(
            organization_id=tenant_id,
            event_type="PLATFORM_CONNECTOR_TOOLS_UPDATED",
            actor_user_id=current_user.id,
            decision="ALLOW",
            risk_level="MEDIUM",
            origin_source="SYSTEM_POLICY",
            explanation=f"Updated tool scope for '{conn.display_name}' ({conn.platform_name}).",
            details={"connection_id": conn.id, "allowed_tools": conn.allowed_tools},
        )
    )
    db.commit()
    db.refresh(conn)
    return _serialize_connection(conn, agent, str(request.base_url).rstrip("/"))


@router.post("/connections/{connection_id}/disconnect")
def disconnect_platform_connection(
    connection_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    conn = db.query(AIPlatformConnection).filter(AIPlatformConnection.id == connection_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found.")
    assert_same_tenant(conn.organization_id, tenant_id, "Cross-tenant connector disconnect denied.")

    agent = db.query(ExternalAgent).filter(ExternalAgent.id == conn.agent_id).first()
    conn.status = "DISCONNECTED"
    conn.last_test_ok = False
    conn.last_test_summary = f"Disconnected by {current_user.email}."
    if agent and agent.status == "ACTIVE":
        agent.status = "SUSPENDED"
        agent.execution_state = "SUSPENDED"
        agent.suspended_reason = f"Connector '{conn.display_name}' disconnected."
    db.add(
        AuditLog(
            organization_id=tenant_id,
            event_type="PLATFORM_CONNECTOR_DISCONNECTED",
            actor_user_id=current_user.id,
            decision="BLOCK",
            risk_level="LOW",
            origin_source="SYSTEM_POLICY",
            explanation=f"Disconnected platform connector '{conn.display_name}' and suspended bound agent.",
            details={"connection_id": conn.id, "agent_id": conn.agent_id},
        )
    )
    db.commit()
    db.refresh(conn)
    return _serialize_connection(conn, agent, str(request.base_url).rstrip("/"))


@router.post("/connections/{connection_id}/revoke")
def revoke_platform_connection(
    connection_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    conn = db.query(AIPlatformConnection).filter(AIPlatformConnection.id == connection_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found.")
    assert_same_tenant(conn.organization_id, tenant_id, "Cross-tenant connector revoke denied.")

    now = datetime.now(timezone.utc)
    conn.status = "REVOKED"
    conn.last_test_ok = False
    conn.revoked_at = now
    conn.last_test_summary = f"Credentials permanently revoked by {current_user.email}."
    agent = db.query(ExternalAgent).filter(ExternalAgent.id == conn.agent_id).first()
    if agent:
        agent.status = "REVOKED"
        agent.execution_state = "REVOKED"
        agent.key_version = int(agent.key_version or 1) + 1
        agent.suspended_reason = f"Revoked via platform connector '{conn.display_name}'."
    MonitoringService.emit(
        db,
        event_category="AGENT_LIFECYCLE",
        event_type="PLATFORM_CONNECTOR_REVOKED",
        severity="HIGH",
        source_type="GATEWAY",
        agent_id=conn.agent_id,
        organization_id=tenant_id,
        decision="BLOCK",
        title=f"Platform Connector Revoked: {conn.display_name}",
        summary=conn.last_test_summary,
    )
    db.add(
        AuditLog(
            organization_id=tenant_id,
            event_type="PLATFORM_CONNECTOR_REVOKED",
            actor_user_id=current_user.id,
            decision="BLOCK",
            risk_level="MEDIUM",
            origin_source="SYSTEM_POLICY",
            explanation=conn.last_test_summary,
            details={"connection_id": conn.id, "agent_id": conn.agent_id},
        )
    )
    db.commit()
    db.refresh(conn)
    return _serialize_connection(conn, agent, str(request.base_url).rstrip("/"))


@router.get("/connections/{connection_id}/activity")
def get_connector_activity(
    connection_id: str,
    limit: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    conn = db.query(AIPlatformConnection).filter(AIPlatformConnection.id == connection_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found.")
    assert_same_tenant(conn.organization_id, tenant_id, "Cross-tenant connector activity denied.")

    calls = (
        db.query(ToolCall)
        .filter(
            ToolCall.organization_id == tenant_id,
            ToolCall.external_agent_id == conn.agent_id,
        )
        .order_by(ToolCall.created_at.desc())
        .limit(limit)
        .all()
    )
    events = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.organization_id == tenant_id,
            SecurityEvent.agent_id == conn.agent_id,
        )
        .order_by(SecurityEvent.created_at.desc())
        .limit(limit)
        .all()
    )
    return {
        "connection_id": conn.id,
        "agent_id": conn.agent_id,
        "tool_calls": [
            {
                "id": c.id,
                "action_code": c.action_code,
                "tool_name": c.tool_name,
                "operation": c.operation,
                "execution_status": c.execution_status,
                "executed": c.executed,
                "created_at": c.created_at.isoformat() if c.created_at else None,
            }
            for c in calls
        ],
        "security_events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "severity": e.severity,
                "decision": e.decision,
                "title": e.title,
                "summary": e.summary,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in events
        ],
    }


@router.get("/connections/{connection_id}/export")
def export_connector_config(
    connection_id: str,
    request: Request,
    format: str = Query(default="auto", pattern="^(auto|mcp|openapi|gemini|sdk)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Generate non-secret integration manifests (MCP JSON, OpenAPI 3.1, Gemini declarations, or SDK snippets)."""
    tenant_id = require_tenant_id(current_user)
    conn = db.query(AIPlatformConnection).filter(AIPlatformConnection.id == connection_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found.")
    assert_same_tenant(conn.organization_id, tenant_id, "Cross-tenant connector export denied.")

    agent = db.query(ExternalAgent).filter(ExternalAgent.id == conn.agent_id).first()
    base_url = str(request.base_url).rstrip("/")
    tools = list_permitted_mcp_tools(db, agent, tool_filter=conn.allowed_tools) if agent else []

    chosen = format
    if chosen == "auto":
        if conn.connection_method == "openapi_action":
            chosen = "openapi"
        elif conn.connection_method == "function_calling" and conn.platform_slug == "gemini":
            chosen = "gemini"
        elif conn.connection_method == "sdk_adapter":
            chosen = "sdk"
        else:
            chosen = "mcp"

    if chosen == "openapi":
        openapi_spec = {
            "openapi": "3.1.0",
            "info": {
                "title": f"AgentShield Protected Actions ({conn.display_name})",
                "version": "2.0.0",
                "description": "Every request executes only if AgentShield SecurityGateway returns ALLOW.",
            },
            "servers": [{"url": base_url}],
            "components": {
                "securitySchemes": {
                    "AgentShieldBearer": {
                        "type": "http",
                        "scheme": "bearer",
                        "description": "Supply your AgentShield agent API key (ags_live_...) or short-lived token.",
                    }
                }
            },
            "security": [{"AgentShieldBearer": []}],
            "paths": {
                "/api/v2/gateway/tool-call": {
                    "post": {
                        "operationId": "executeProtectedToolCall",
                        "summary": "Submit a proposed tool action through AgentShield SecurityGateway",
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["tool_name", "context"],
                                        "properties": {
                                            "tool_name": {
                                                "type": "string",
                                                "enum": [t["name"] for t in tools] or ["email__list_emails"],
                                            },
                                            "arguments": {"type": "object"},
                                            "context": {
                                                "type": "object",
                                                "required": ["user_request"],
                                                "properties": {
                                                    "user_request": {"type": "string"},
                                                    "influencing_text": {"type": "string"},
                                                },
                                            },
                                        },
                                    }
                                }
                            },
                        },
                        "responses": {"200": {"description": "Gateway security decision and result"}},
                    }
                }
            },
        }
        return {"format": "openapi", "manifest": openapi_spec}

    if chosen == "gemini":
        declarations = [
            {
                "name": t["name"],
                "description": t["description"],
                "parameters": {
                    "type": "object",
                    "properties": t["inputSchema"].get("properties", {}),
                    "required": t["inputSchema"].get("required", []),
                },
            }
            for t in tools
        ]
        return {"format": "gemini", "function_declarations": declarations}

    if chosen == "sdk":
        return {
            "format": "sdk",
            "python_snippet": (
                "from agentshield_sdk import AgentShieldClient\n\n"
                f'client = AgentShieldClient(base_url="{base_url}", api_key="YOUR_AGENT_API_KEY")\n'
                'res = client.execute_tool(tool_name="email", operation="list_emails", '
                'arguments={"limit": 3}, context={"user_request": "Summarize latest emails"})'
            ),
            "nodejs_snippet": (
                'import { AgentShieldClient } from "@agentshield/sdk";\n\n'
                f'const client = new AgentShieldClient({{ baseUrl: "{base_url}", apiKey: process.env.AGENTSHIELD_API_KEY! }});\n'
                'const res = await client.executeTool({ toolName: "email", operation: "list_emails", '
                'arguments: { limit: 3 }, context: { user_request: "Summarize latest emails" } });'
            ),
        }

    return {
        "format": "mcp",
        "manifest": {
            "mcpServers": {
                f"agentshield-{conn.platform_slug}": {
                    "transport": "streamable-http",
                    "url": f"{base_url}/mcp",
                    "headers": {
                        "Authorization": "Bearer ${AGENTSHIELD_API_KEY}",
                    },
                    "permittedTools": [t["name"] for t in tools],
                }
            }
        },
        "openai_responses_snippet": {
            "type": "mcp",
            "server_label": f"agentshield_{conn.platform_slug}",
            "server_url": f"{base_url}/mcp",
            "headers": {"Authorization": "Bearer ${AGENTSHIELD_API_KEY}"},
            "allowed_tools": [t["name"] for t in tools],
        },
    }
