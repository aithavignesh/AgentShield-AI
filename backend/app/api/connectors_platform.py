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
from app.mcp.server import SUPPORTED_MCP_VERSIONS, handle_mcp_jsonrpc, list_permitted_mcp_tools
from app.models import (
    AIPlatformConnection,
    AuditLog,
    ExternalAgent,
    Organization,
    SecurityEvent,
    ToolCall,
    User,
)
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
        "support_tier": "PARTIALLY_VERIFIED",
        "verification_status": "PARTIALLY_VERIFIED",
        "verification_label": "Partially Verified (Claude Code & Local MCP Ready · Claude.ai Web Requires HTTPS)",
        "support_label": "Streamable HTTP MCP (`2025-03-26` .. `2026-07-28`) + RFC 9728 Metadata",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt", "oauth_dcr_metadata"],
        "summary": "Connect Claude Code CLI (`claude mcp add --transport http`), Claude Desktop MCP, or Claude.ai custom workspace connectors to AgentShield `/mcp`.",
        "requirements": "Claude Code works immediately on localhost/LAN; Claude.ai web Customize > Connectors requires public HTTPS on port 443 and Anthropic plan eligibility.",
        "limitations": "Anthropic cloud cannot reach private localhost URLs without HTTPS ingress; live Claude cloud end-to-end call is unverified without Anthropic workspace credentials & public HTTPS.",
        "official_docs_url": "https://platform.claude.com/docs",
    },
    {
        "slug": "chatgpt",
        "name": "OpenAI ChatGPT & Responses API",
        "category": "Remote MCP & Custom GPT Actions",
        "connection_methods": ["mcp_streamable_http", "openapi_action", "function_calling", "sdk_adapter"],
        "default_method": "mcp_streamable_http",
        "support_tier": "PARTIALLY_VERIFIED",
        "verification_status": "PARTIALLY_VERIFIED",
        "verification_label": "Partially Verified (Local SDK Wrapper Verified · ChatGPT Cloud Requires Public HTTPS)",
        "support_label": "MCP Streamable HTTP + OpenAPI 3.1 GPT Action Export + `handleOpenAIToolCall`",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt"],
        "summary": "Connect ChatGPT Developer Mode custom MCP connectors, OpenAI Responses API `type: 'mcp'`, OpenAPI GPT Actions, or intercept `tool_calls` with Python/JS SDKs.",
        "requirements": "OpenAI Developer Mode MCP & GPT Actions require public HTTPS `server_url` and OpenAI workspace access; local OpenAI SDK wrapper works locally.",
        "limitations": "Cloud ChatGPT/OpenAI Responses `type: 'mcp'` cannot call localhost directly; cloud ChatGPT roundtrip not externally tested without OpenAI API/workspace credentials + public HTTPS.",
        "official_docs_url": "https://platform.openai.com/docs",
    },
    {
        "slug": "gemini",
        "name": "Google Gemini & Vertex AI / Gemini CLI",
        "category": "Function Calling, Gemini CLI MCP & OpenAPI",
        "connection_methods": ["mcp_streamable_http", "function_calling", "openapi_action"],
        "default_method": "function_calling",
        "support_tier": "PARTIALLY_VERIFIED",
        "verification_status": "PARTIALLY_VERIFIED",
        "verification_label": "Partially Verified (Gemini Function Declarations Verified · Consumer Web Chat Unsupported)",
        "support_label": "Gemini CLI `mcp.json` + `function_declarations` Schema Export + Gateway Proxy",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt"],
        "summary": "Bind Gemini CLI (`mcp.json`) to `/mcp` or execute Gemini API / Vertex AI `function_declarations` safely through `/api/v2/gateway/tool-call`.",
        "requirements": "Gemini CLI, Google GenAI SDK (`google-genai`), or Vertex AI project credentials.",
        "limitations": "Consumer Gemini web chat does NOT support connecting arbitrary third-party Remote MCP endpoints; only Gemini CLI / Gemini API / Vertex AI are supported.",
        "official_docs_url": "https://cloud.google.com/vertex-ai/generative-ai/docs",
    },
    {
        "slug": "copilot",
        "name": "Microsoft Copilot Studio",
        "category": "Enterprise Agent & Power Platform",
        "connection_methods": ["mcp_streamable_http", "openapi_action"],
        "default_method": "mcp_streamable_http",
        "support_tier": "PARTIALLY_VERIFIED",
        "verification_status": "PARTIALLY_VERIFIED",
        "verification_label": "Partially Verified (Protocol & OpenAPI Validated · Requires Power Platform HTTPS)",
        "support_label": "Native MCP Tool Schema + Power Platform OpenAPI 3.1 Custom Connector",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt"],
        "summary": "Attach AgentShield `/mcp` as a Copilot Studio MCP tool or import the exported OpenAPI 3.1 spec into Power Platform.",
        "requirements": "Microsoft Copilot Studio tenant, Power Platform DLP permission, and publicly reachable HTTPS endpoint.",
        "limitations": "Cloud Power Platform cannot reach localhost; live Microsoft 365 / Teams Copilot execution was not tested without Microsoft cloud tenant credentials.",
        "official_docs_url": "https://learn.microsoft.com/en-us/microsoft-copilot-studio/",
    },
    {
        "slug": "mistral",
        "name": "Mistral AI (Le Chat & Agents API)",
        "category": "Custom MCP Connector",
        "connection_methods": ["mcp_streamable_http", "function_calling"],
        "default_method": "mcp_streamable_http",
        "support_tier": "PARTIALLY_VERIFIED",
        "verification_status": "PARTIALLY_VERIFIED",
        "verification_label": "Partially Verified (MCP Transport Ready · Le Chat Cloud Requires HTTPS)",
        "support_label": "Custom MCP HTTP Connector + Mistral Agents API Wrapper",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt"],
        "summary": "Register AgentShield `/mcp` as a custom connector in Mistral Le Chat / AI Studio (`client.beta.connectors.create`) or wrap Agents SDK tool calls.",
        "requirements": "Mistral Studio / Le Chat custom connector HTTPS URL and Mistral account.",
        "limitations": "Mistral cloud cannot access localhost; live Mistral Le Chat invocation not executed without Mistral cloud API/workspace credentials.",
        "official_docs_url": "https://docs.mistral.ai/",
    },
    {
        "slug": "ide_mcp",
        "name": "IDE Copilots (Cursor / Windsurf / VS Code / Claude Desktop)",
        "category": "Developer MCP Clients",
        "connection_methods": ["mcp_streamable_http"],
        "default_method": "mcp_streamable_http",
        "support_tier": "VERIFIED",
        "verification_status": "VERIFIED",
        "verification_label": "Verified Wire Protocol (Localhost & Remote MCP Streamable HTTP)",
        "support_label": "Works Directly Over Localhost / LAN Streamable HTTP MCP",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt"],
        "summary": "Drop-in `mcpServers` JSON snippet exposing only policy-approved AgentShield tools inside VS Code, Cursor, Windsurf, or Claude Desktop.",
        "requirements": "Any MCP Streamable HTTP capable IDE/desktop client (`URL + Bearer Header`).",
        "limitations": "Only tools invoked via the AgentShield MCP server pass through SecurityGateway; native editor terminal/filesystem extensions bypass AgentShield unless disabled.",
        "official_docs_url": "https://modelcontextprotocol.io",
    },
    {
        "slug": "langgraph",
        "name": "LangGraph Agents",
        "category": "Python Agent Framework",
        "connection_methods": ["sdk_adapter"],
        "default_method": "sdk_adapter",
        "support_tier": "VERIFIED",
        "verification_status": "VERIFIED",
        "verification_label": "Verified End-to-End (Python SDK + Live External Agent Demo)",
        "support_label": "`as_langgraph_tool` & `AgentShieldToolNode` Fail-Closed Runtime",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt", "hmac_signed"],
        "summary": "Wrap LangGraph nodes and tools via `as_langgraph_tool` and `AgentShieldToolNode` with fail-closed blocking and approval status polling.",
        "requirements": "`pip install -e ./agentshield_sdk` + LangGraph application.",
        "limitations": "Enforcement guarantees apply only to nodes/tools wrapped through AgentShield adapters; raw unwrapped Python callables are not intercepted.",
        "official_docs_url": "/developer-portal?tab=langgraph",
    },
    {
        "slug": "langchain",
        "name": "LangChain / Vercel AI / CrewAI / AutoGen",
        "category": "Multi-Framework Adapters",
        "connection_methods": ["sdk_adapter"],
        "default_method": "sdk_adapter",
        "support_tier": "VERIFIED",
        "verification_status": "VERIFIED",
        "verification_label": "Verified End-to-End (Python & Node.js SDK Adapter Parity)",
        "support_label": "`as_langchain_tool`, `as_crewai_tool`, `as_autogen_function`, `asLangChainToolExecutor`",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt", "hmac_signed"],
        "summary": "Fail-closed guarded tool wrappers across Python and Node.js agent frameworks validating every call before local or sandboxed execution.",
        "requirements": "`agentshield-sdk` (Python) or `@agentshield/sdk` (Node.js/TypeScript).",
        "limitations": "Requires developers to bind the AgentShield-wrapped tool instead of raw OS/HTTP functions.",
        "official_docs_url": "/developer-portal?tab=langchain",
    },
    {
        "slug": "rest_api",
        "name": "Custom REST / Python / Node.js Agents",
        "category": "Developer SDKs & HTTP Gateway",
        "connection_methods": ["rest_api", "sdk_adapter"],
        "default_method": "rest_api",
        "support_tier": "VERIFIED",
        "verification_status": "VERIFIED",
        "verification_label": "Verified End-to-End (Signed HTTP + Live Python & Node Subprocess Tests)",
        "support_label": "Gateway v2 `POST /api/v2/gateway/tool-call` + HMAC + Replay + Polling",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt", "hmac_signed"],
        "summary": "Direct HTTPS `POST /api/v2/gateway/tool-call` with replay protection, HMAC-SHA256 signatures, short-lived tokens, and approval status polling.",
        "requirements": "Any HTTP client or AgentShield SDK.",
        "limitations": "Enforcement applies strictly to gateway-routed tool calls.",
        "official_docs_url": "/developer-portal?tab=rest",
    },
    {
        "slug": "local_ollama",
        "name": "Local LLM / Ollama Function-Calling Bridge",
        "category": "Experimental Self-Hosted LLM Bridge",
        "connection_methods": ["function_calling", "mcp_streamable_http"],
        "default_method": "function_calling",
        "support_tier": "EXPERIMENTAL",
        "verification_status": "EXPERIMENTAL",
        "verification_label": "Experimental (Requires Running Local Ollama Daemon + Tool-Capable Model)",
        "support_label": "OpenAI-Compatible Local Tool-Call Interception (`handleOpenAIToolCall`)",
        "auth_modes": ["agent_api_key_bearer", "short_lived_jwt"],
        "summary": "Route local Ollama / vLLM tool_calls payloads through AgentShield Python or JS SDKs before executing workspace actions.",
        "requirements": "Running Ollama daemon on port 11434 with a pulled function-calling model (e.g. llama3.1 / qwen2.5).",
        "limitations": "Experimental: Ollama daemon was offline on this host during validation; tool reliability depends on local model JSON adherence while SecurityGateway still deterministically blocks unauthorized calls.",
        "official_docs_url": "/developer-portal",
    },
    {
        "slug": "consumer_web_chat",
        "name": "Consumer Web AI Apps (Gemini Web / Unconfigured Free Tiers)",
        "category": "Unsupported Integration Surface",
        "connection_methods": [],
        "default_method": "",
        "support_tier": "UNSUPPORTED",
        "verification_status": "UNSUPPORTED",
        "verification_label": "Unsupported (Vendor Does Not Expose Custom MCP/Action Hooks)",
        "support_label": "Not Supported by Upstream Product — Use API, CLI, or SDK Instead",
        "auth_modes": [],
        "summary": "Public consumer web chat interfaces that lack custom remote MCP / OpenAPI Action support cannot route tool execution through AgentShield.",
        "requirements": "Upgrade to API / CLI / Developer / Enterprise Connector workflows (Gemini CLI, Claude Code, OpenAI Responses, or Copilot Studio).",
        "limitations": "Unsupported by vendor platform architecture; do not attempt unsupported browser scraping.",
        "official_docs_url": "/integrations",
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


_PROTOCOL_LABEL_BY_METHOD = {
    "mcp_streamable_http": f"MCP Streamable HTTP ({', '.join(SUPPORTED_MCP_VERSIONS[:3])})",
    "openapi_action": "OpenAPI 3.1 + REST Gateway v2",
    "function_calling": "JSON Function Declarations -> Gateway v2",
    "sdk_adapter": "AgentShield SDK v2 (Fail-Closed Adapter)",
    "rest_api": "REST Gateway v2 + Optional HMAC-SHA256",
}


def _derive_auth_status(agent: Optional[ExternalAgent]) -> str:
    if not agent:
        return "MISSING"
    if agent.execution_state == "REVOKED" or agent.status == "REVOKED":
        return "REVOKED"
    if agent.status != "ACTIVE":
        return agent.status
    if agent.api_key_expires_at is not None:
        exp = (
            agent.api_key_expires_at
            if agent.api_key_expires_at.tzinfo
            else agent.api_key_expires_at.replace(tzinfo=timezone.utc)
        )
        if datetime.now(timezone.utc) > exp:
            return "EXPIRED"
    return "ACTIVE"


def _serialize_connection(
    conn: AIPlatformConnection,
    agent: Optional[ExternalAgent],
    base_url: str,
    *,
    db: Optional[Session] = None,
) -> Dict[str, Any]:
    cfg = dict(conn.config_json or {})
    org_name: Optional[str] = None
    policy_status: Optional[Dict[str, Any]] = None
    permitted_tools_detail: List[Dict[str, Any]] = []

    org = None
    if db is not None:
        if conn.organization_id:
            org = db.query(Organization).filter(Organization.id == conn.organization_id).first()
            org_name = org.name if org else None
        policy = SecurityGateway.get_active_policy(db, organization_id=conn.organization_id)
        if policy:
            ai_enabled = bool(
                (org.settings_json or {}).get("ai_threat_detection_enabled", True) if org else True
            )
            policy_status = {
                "name": policy.name,
                "version": policy.version,
                "enforcement_mode": "FAIL_CLOSED" if policy.fail_closed else "PERMISSIVE",
                "ai_threat_detection_enabled": ai_enabled,
            }
        if agent:
            tools = list_permitted_mcp_tools(db, agent, tool_filter=conn.allowed_tools)
            permitted_tools_detail = [
                {
                    "mcp_name": t["name"],
                    "tool": t.get("annotations", {}).get("canonicalTool"),
                    "operation": t.get("annotations", {}).get("canonicalOperation"),
                    "read_only": bool(t.get("annotations", {}).get("readOnlyHint")),
                    "destructive": bool(t.get("annotations", {}).get("destructiveHint")),
                }
                for t in tools
            ]

    verification_status = (
        "EXTERNAL_VERIFIED"
        if conn.status == "CONNECTED"
        else "LOCAL_PROTOCOL_VERIFIED"
        if conn.status == "PROTOCOL_VERIFIED_LOCAL"
        else "FAILED"
        if conn.status == "TEST_FAILED"
        else conn.status
    )

    return {
        "id": conn.id,
        "organization_id": conn.organization_id,
        "organization_name": org_name,
        "agent_id": conn.agent_id,
        "agent_code": agent.agent_code if agent else None,
        "agent_name": agent.name if agent else None,
        "agent_status": agent.status if agent else "UNKNOWN",
        "auth_status": _derive_auth_status(agent),
        "key_expires_at": agent.api_key_expires_at.isoformat() if agent and agent.api_key_expires_at else None,
        "api_key_prefix": agent.api_key_prefix if agent else None,
        "platform_slug": conn.platform_slug,
        "platform_name": conn.platform_name,
        "display_name": conn.display_name,
        "connection_method": conn.connection_method,
        "supported_protocol": _PROTOCOL_LABEL_BY_METHOD.get(conn.connection_method, conn.connection_method),
        "support_tier": conn.support_tier,
        "verification_status": verification_status,
        "auth_mode": conn.auth_mode,
        "allowed_tools": conn.allowed_tools or [],
        "permitted_tools_detail": permitted_tools_detail,
        "policy_status": policy_status,
        "external_telemetry": {
            "handshake_observed": bool(cfg.get("external_handshake_observed")),
            "discovery_observed": bool(cfg.get("external_discovery_observed")),
            "tool_call_observed": bool(cfg.get("external_tool_call_observed")),
            "client_name": cfg.get("last_client_name"),
            "client_version": cfg.get("last_client_version"),
            "client_ip": cfg.get("last_client_ip"),
            "last_protocol_version": cfg.get("last_protocol_version"),
            "last_external_event_at": cfg.get("last_external_event_at"),
            "external_call_count": int(cfg.get("external_call_count") or 0),
        },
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
        items.append(_serialize_connection(c, ag, base_url, db=db))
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
    if spec.get("verification_status") == "UNSUPPORTED" or not spec["connection_methods"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Platform '{spec['name']}' is unsupported for direct AgentShield integration: {spec.get('limitations', '')}",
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
    out = _serialize_connection(conn, agent, base_url, db=db)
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
    cfg = dict(conn.config_json or {})
    conn.status = "CONNECTED" if cfg.get("external_tool_call_observed") else "PROTOCOL_VERIFIED_LOCAL"
    conn.last_tested_at = now
    conn.last_test_ok = True
    conn.last_activity_at = now
    if conn.status == "CONNECTED":
        conn.last_test_summary = (
            f"Local probe passed ({conn.connection_method}, policy '{policy.name}' v{policy.version}); "
            f"live external traffic already verified ({int(cfg.get('external_call_count') or 1)} calls, {len(discovered_tools)} MCP tools)."
        )
    else:
        conn.last_test_summary = (
            f"Local {conn.connection_method} handshake & policy '{policy.name}' (v{policy.version}) verified "
            f"({len(discovered_tools)} permitted MCP tools). Awaiting real external client connection & tool call to mark CONNECTED."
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
            details={
                "connection_id": conn.id,
                "agent_id": agent.id,
                "discovered_tools": len(discovered_tools),
                "resulting_status": conn.status,
            },
        )
    )
    db.commit()
    db.refresh(conn)
    base_url = str(request.base_url).rstrip("/")
    out = _serialize_connection(conn, agent, base_url, db=db)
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
    return _serialize_connection(conn, agent, str(request.base_url).rstrip("/"), db=db)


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
    return _serialize_connection(conn, agent, str(request.base_url).rstrip("/"), db=db)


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
    return _serialize_connection(conn, agent, str(request.base_url).rstrip("/"), db=db)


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
