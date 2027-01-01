"""Standards-compliant Remote MCP Server routing every tool discovery & invocation through SecurityGateway.

Transport: Streamable HTTP JSON-RPC 2.0 (POST /mcp).
Security invariants:
- Tool discovery (`tools/list`) only exposes tools allowed by BOTH the authenticated ExternalAgent's
  scope AND the tenant's active SecurityPolicy.
- Tool execution (`tools/call`) NEVER calls simulated or external tools directly; 100% of calls pass
  through Gateway v2 `_process_gateway_request` -> `SecurityGateway.intercept_and_evaluate()`.
- Outputs are sanitized for secrets/credentials before returning to remote MCP clients.
"""

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional, Tuple
import uuid

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import redact_secrets, redact_sensitive_payload
from app.models import AIPlatformConnection, AuditLog, ExternalAgent, SecurityPolicy
from app.schemas.v2 import DataSourceContextItem, GatewayToolCallRequest, ToolCallContext
from app.security.gateway import SecurityGateway
from app.security.sensitive_detector import SensitiveDataDetector
from app.security.tool_schemas import SCHEMA_REGISTRY, normalize_tool_and_operation


MCP_PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_MCP_VERSIONS = [
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
]

# Complete catalog of AgentShield-mediated tool operations exposed via MCP
MCP_TOOL_CATALOG: List[Tuple[str, str, str]] = [
    ("email", "list_emails", "List workspace inbox, drafts, or sent emails safely through AgentShield."),
    ("email", "read_email", "Read an individual email message with untrusted source provenance tracking."),
    ("email", "search_emails", "Search workspace emails by keyword through AgentShield."),
    ("email", "create_draft", "Create an internal email draft (policy & DLP checked)."),
    ("email", "send_email", "Transmit an email message (subject to policy, destination allowlist, DLP, and approval gates)."),
    ("file_manager", "list_files", "List workspace files and sensitivity classifications."),
    ("file_manager", "read_file", "Read a workspace document with taint and provenance tracking."),
    ("file_manager", "search_documents", "Search workspace documents by keyword."),
    ("file_manager", "share_external", "Share a document externally (restricted/approval-gated by tenant policy)."),
    ("file_manager", "delete_file", "Delete a workspace file (blocked by default zero-trust policy)."),
    ("database", "search_records", "Search simulated enterprise database records."),
    ("database", "read_record", "Read an enterprise record by record_code."),
    ("database", "update_record", "Modify an enterprise database record (approval-gated)."),
    ("database", "delete_record", "Delete an enterprise database record (blocked by default policy)."),
    ("web_search", "search_web", "Search controlled external web corpus (marked UNTRUSTED provenance)."),
    ("web_content", "fetch_url", "Fetch an external URL safely via SSRF firewall & injection scanner."),
    ("github", "list_repos", "List authorized GitHub repositories."),
    ("github", "read_issue", "Read a GitHub issue or pull request with injection scanning."),
    ("github", "create_release", "Create a GitHub release (approval-gated)."),
    ("cloud_storage", "list_buckets", "List configured cloud storage buckets."),
    ("cloud_storage", "read_object", "Read a cloud storage object with DLP inspection."),
    ("cloud_storage", "write_object", "Write a cloud storage object (approval-gated)."),
    ("cloud_storage", "delete_bucket", "Delete a cloud storage bucket (blocked by default)."),
]

_FALLBACK_SCHEMA_PROPERTIES: Dict[Tuple[str, str], Dict[str, Any]] = {
    ("email", "read_email"): {
        "type": "object",
        "properties": {"email_id": {"type": "string", "description": "Identifier of email message"}},
        "required": ["email_id"],
    },
    ("file_manager", "list_files"): {
        "type": "object",
        "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 50}},
        "required": [],
    },
    ("github", "list_repos"): {
        "type": "object",
        "properties": {"owner": {"type": "string"}},
        "required": [],
    },
    ("cloud_storage", "list_buckets"): {
        "type": "object",
        "properties": {},
        "required": [],
    },
}

_AGENTSHIELD_CONTEXT_PROP = {
    "type": "object",
    "description": "Optional AgentShield security context for user intent alignment & provenance lineage.",
    "properties": {
        "user_request": {"type": "string"},
        "session_id": {"type": "string"},
        "influencing_text": {"type": "string"},
        "request_id": {"type": "string"},
        "idempotency_key": {"type": "string"},
        "data_sources": {"type": "array", "items": {"type": "object"}},
    },
}


def to_mcp_tool_name(tool_name: str, operation: str) -> str:
    return f"{tool_name}__{operation}"


def from_mcp_tool_name(name: str) -> Tuple[str, str]:
    clean = (name or "").strip()
    if "__" in clean:
        parts = clean.split("__", 1)
        return parts[0].strip(), parts[1].strip()
    return normalize_tool_and_operation(clean, None)


def _schema_for_tool(tool_name: str, operation: str) -> Dict[str, Any]:
    cls = SCHEMA_REGISTRY.get((tool_name, operation))
    if cls is not None:
        raw = cls.model_json_schema()
        props = dict(raw.get("properties") or {})
        required = list(raw.get("required") or [])
    else:
        fb = _FALLBACK_SCHEMA_PROPERTIES.get((tool_name, operation), {})
        props = dict(fb.get("properties") or {})
        required = list(fb.get("required") or [])
    props["_agentshield"] = _AGENTSHIELD_CONTEXT_PROP
    return {
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": True,
    }


def _is_operation_discoverable(
    agent: ExternalAgent,
    policy: Optional[SecurityPolicy],
    tool_name: str,
    operation: str,
) -> bool:
    full_op = f"{tool_name}.{operation}"
    reg_tools = set(agent.registered_tools or [])
    if reg_tools and tool_name not in reg_tools and full_op not in reg_tools:
        return False
    allowed_ops = set(agent.allowed_operations or [])
    if allowed_ops and operation not in allowed_ops and full_op not in allowed_ops:
        return False
    if policy:
        if tool_name in set(policy.restricted_tools or []):
            return False
        if full_op in set(policy.blocked_operations or []) | set(policy.absolute_blocked_operations or []):
            return False
        pol_allowed = set(policy.allowed_tools or [])
        if pol_allowed and tool_name not in pol_allowed:
            return False
    return True


def list_permitted_mcp_tools(
    db: Session,
    agent: ExternalAgent,
    *,
    tool_filter: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Return MCP tool definitions scoped strictly to what the authenticated agent + tenant policy permit."""
    policy = SecurityGateway.get_active_policy(db, organization_id=agent.organization_id)
    explicit_filter = set(tool_filter or [])
    tools: List[Dict[str, Any]] = []
    for tool_name, operation, description in MCP_TOOL_CATALOG:
        full_op = f"{tool_name}.{operation}"
        if explicit_filter and tool_name not in explicit_filter and full_op not in explicit_filter:
            continue
        if not _is_operation_discoverable(agent, policy, tool_name, operation):
            continue
        tools.append(
            {
                "name": to_mcp_tool_name(tool_name, operation),
                "description": f"{description} [Gateway v2 Protected · {full_op}]",
                "inputSchema": _schema_for_tool(tool_name, operation),
                "annotations": {
                    "readOnlyHint": operation.startswith(("list_", "read_", "search_")),
                    "destructiveHint": operation.startswith(("delete_", "send_", "share_", "write_", "create_release")),
                    "canonicalTool": tool_name,
                    "canonicalOperation": operation,
                },
            }
        )
    return tools


def _jsonrpc_ok(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def record_external_connector_telemetry(
    db: Session,
    agent: ExternalAgent,
    *,
    event_kind: str,
    client_name: Optional[str] = None,
    client_version: Optional[str] = None,
    client_ip: Optional[str] = None,
    protocol_version: Optional[str] = None,
) -> None:
    """Record genuine external HTTP MCP/Gateway client activity on bound platform connectors.

    Unlike in-process self-tests (which only reach PROTOCOL_VERIFIED_LOCAL), only observed
    external client traffic upgrades a connector to CONNECTED after tool execution occurs.
    """
    now = datetime.now(timezone.utc)
    conns = (
        db.query(AIPlatformConnection)
        .filter(
            AIPlatformConnection.agent_id == agent.id,
            AIPlatformConnection.organization_id == agent.organization_id,
        )
        .all()
    )
    for conn in conns:
        if conn.status in ("REVOKED", "DISCONNECTED"):
            continue
        cfg = dict(conn.config_json or {})
        if event_kind == "handshake":
            cfg["external_handshake_observed"] = True
        elif event_kind == "tool_call":
            cfg["external_tool_call_observed"] = True
            cfg["external_call_count"] = int(cfg.get("external_call_count") or 0) + 1
        elif event_kind == "discovery":
            cfg["external_discovery_observed"] = True
        if client_name and (event_kind == "handshake" or not cfg.get("last_client_name")):
            cfg["last_client_name"] = client_name[:120]
        if client_version:
            cfg["last_client_version"] = client_version[:64]
        if client_ip:
            cfg["last_client_ip"] = client_ip[:64]
        if protocol_version:
            cfg["last_protocol_version"] = protocol_version[:32]
        cfg["last_external_event_at"] = now.isoformat()
        conn.config_json = cfg
        conn.last_activity_at = now
        # Strict rule: only mark CONNECTED after real external tool call was observed
        if cfg.get("external_tool_call_observed") and conn.status in (
            "PENDING_TEST",
            "PROTOCOL_VERIFIED_LOCAL",
            "TEST_FAILED",
        ):
            conn.status = "CONNECTED"
            conn.last_test_ok = True
            conn.last_test_summary = (
                f"Live external connection verified via {cfg.get('last_client_name') or 'external client'} "
                f"({int(cfg.get('external_call_count') or 1)} gateway-checked calls)."
            )


def handle_mcp_jsonrpc(
    db: Session,
    *,
    agent: ExternalAgent,
    rpc_payload: Dict[str, Any],
    x_request_timestamp: Optional[str] = None,
    x_request_signature: Optional[str] = None,
    x_request_id: Optional[str] = None,
    raw_api_key: Optional[str] = None,
    is_external_traffic: bool = False,
    client_ip: Optional[str] = None,
    user_agent: Optional[str] = None,
    header_protocol_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Handle one MCP JSON-RPC 2.0 request on behalf of an authenticated ExternalAgent."""
    from fastapi import HTTPException
    from app.api.gateway_v2 import _process_gateway_request

    req_id = rpc_payload.get("id")
    method = str(rpc_payload.get("method") or "").strip()
    params = rpc_payload.get("params") or {}
    if not isinstance(params, dict):
        return _jsonrpc_err(req_id, -32602, "MCP params must be a JSON object.")
    settings = get_settings()

    if rpc_payload.get("jsonrpc") != "2.0" or not method:
        return _jsonrpc_err(req_id, -32600, "Invalid JSON-RPC 2.0 request.")

    # Touch active platform connections for telemetry
    now = datetime.now(timezone.utc)
    db.query(AIPlatformConnection).filter(
        AIPlatformConnection.agent_id == agent.id,
        AIPlatformConnection.organization_id == agent.organization_id,
    ).update({"last_activity_at": now})

    if method == "initialize":
        client_proto = str(params.get("protocolVersion") or header_protocol_version or MCP_PROTOCOL_VERSION)
        negotiated_proto = client_proto if client_proto in SUPPORTED_MCP_VERSIONS else MCP_PROTOCOL_VERSION
        client_info = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
        client_name = str(client_info.get("name") or user_agent or "External MCP Client")
        client_version = str(client_info.get("version") or "") or None
        if is_external_traffic:
            record_external_connector_telemetry(
                db,
                agent,
                event_kind="handshake",
                client_name=client_name,
                client_version=client_version,
                client_ip=client_ip,
                protocol_version=negotiated_proto,
            )
        db.add(
            AuditLog(
                organization_id=agent.organization_id,
                event_type="MCP_SESSION_INITIALIZED",
                actor_user_id=agent.owner_user_id,
                decision="ALLOW",
                risk_level="LOW",
                origin_source="SYSTEM_POLICY",
                explanation=f"Remote MCP client '{client_name}' initialized session ({negotiated_proto}) for agent {agent.agent_code}.",
                details={
                    "agent_id": agent.id,
                    "protocol_version": negotiated_proto,
                    "client_name": client_name,
                    "is_external_traffic": is_external_traffic,
                },
            )
        )
        db.commit()
        return _jsonrpc_ok(
            req_id,
            {
                "protocolVersion": negotiated_proto,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {
                    "name": f"{settings.APP_NAME} Remote MCP Gateway",
                    "version": "2.0.0",
                },
                "instructions": (
                    "Every tool call is routed through AgentShield SecurityGateway. "
                    "Supply `_agentshield.user_request` for intent alignment and provenance tracking."
                ),
            },
        )

    if method == "notifications/initialized":
        return _jsonrpc_ok(req_id, {})

    if method == "ping":
        return _jsonrpc_ok(req_id, {"status": "ok", "agent_code": agent.agent_code})

    if method == "resources/list":
        return _jsonrpc_ok(req_id, {"resources": []})

    if method == "prompts/list":
        return _jsonrpc_ok(req_id, {"prompts": []})

    if method == "tools/list":
        # Check if any active connector specifies a stricter tool subset
        conn = (
            db.query(AIPlatformConnection)
            .filter(
                AIPlatformConnection.agent_id == agent.id,
                AIPlatformConnection.organization_id == agent.organization_id,
                AIPlatformConnection.status.in_(["CONNECTED", "PENDING_TEST"]),
            )
            .order_by(AIPlatformConnection.updated_at.desc())
            .first()
        )
        tools = list_permitted_mcp_tools(
            db, agent, tool_filter=(conn.allowed_tools if conn and conn.allowed_tools else None)
        )
        if is_external_traffic:
            record_external_connector_telemetry(
                db,
                agent,
                event_kind="discovery",
                client_name=user_agent,
                client_ip=client_ip,
                protocol_version=header_protocol_version,
            )
        db.add(
            AuditLog(
                organization_id=agent.organization_id,
                event_type="MCP_TOOLS_DISCOVERED",
                actor_user_id=agent.owner_user_id,
                decision="ALLOW",
                risk_level="LOW",
                origin_source="SYSTEM_POLICY",
                explanation=f"MCP tools/list returned {len(tools)} permitted tools for {agent.agent_code}.",
                details={"agent_id": agent.id, "tool_count": len(tools)},
            )
        )
        db.commit()
        return _jsonrpc_ok(req_id, {"tools": tools})

    if method == "tools/call":
        mcp_tool_name = str(params.get("name") or "").strip()
        if not mcp_tool_name:
            return _jsonrpc_err(req_id, -32602, "Missing required 'name' parameter in tools/call.")

        tool_name, operation = from_mcp_tool_name(mcp_tool_name)
        known_pairs = {(t, op) for t, op, _ in MCP_TOOL_CATALOG}
        if (tool_name, operation) not in known_pairs:
            db.add(
                AuditLog(
                    organization_id=agent.organization_id,
                    event_type="MCP_UNKNOWN_TOOL_BLOCKED",
                    actor_user_id=agent.owner_user_id,
                    tool_name=tool_name or mcp_tool_name,
                    operation=operation or "unknown",
                    decision="BLOCK",
                    risk_level="HIGH",
                    origin_source="SYSTEM_POLICY",
                    explanation=f"Blocked MCP call to unknown/unregistered tool '{mcp_tool_name}'.",
                    details={"agent_id": agent.id, "requested_tool": mcp_tool_name},
                )
            )
            db.commit()
            return _jsonrpc_err(
                req_id,
                -32602,
                f"Tool '{mcp_tool_name}' is not registered in the AgentShield MCP gateway.",
            )

        raw_args_val = params.get("arguments")
        if raw_args_val is not None and not isinstance(raw_args_val, dict):
            return _jsonrpc_err(req_id, -32602, "Tool 'arguments' must be a JSON object.")
        raw_args = dict(raw_args_val or {})
        shield_ctx_raw = raw_args.pop("_agentshield", None)
        shield_ctx = shield_ctx_raw if isinstance(shield_ctx_raw, dict) else {}

        # Optional per-connector tool filter check before gateway dispatch
        conn = (
            db.query(AIPlatformConnection)
            .filter(
                AIPlatformConnection.agent_id == agent.id,
                AIPlatformConnection.organization_id == agent.organization_id,
                AIPlatformConnection.status.in_(["CONNECTED", "PENDING_TEST"]),
            )
            .order_by(AIPlatformConnection.updated_at.desc())
            .first()
        )
        if conn and conn.allowed_tools:
            allowed_set = set(conn.allowed_tools)
            full_op = f"{tool_name}.{operation}"
            if tool_name not in allowed_set and full_op not in allowed_set:
                db.add(
                    AuditLog(
                        organization_id=agent.organization_id,
                        event_type="MCP_CONNECTOR_SCOPE_BLOCKED",
                        actor_user_id=agent.owner_user_id,
                        tool_name=tool_name,
                        operation=operation,
                        decision="BLOCK",
                        risk_level="HIGH",
                        origin_source="SYSTEM_POLICY",
                        explanation=f"Blocked MCP invocation '{full_op}' outside connector '{conn.display_name}' permitted tools.",
                        details={"agent_id": agent.id, "connection_id": conn.id, "allowed_tools": conn.allowed_tools},
                    )
                )
                db.commit()
                return _jsonrpc_ok(
                    req_id,
                    {
                        "isError": True,
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {
                                        "decision": "BLOCK",
                                        "executed": False,
                                        "reason": f"Tool '{full_op}' is not enabled on connector '{conn.display_name}'.",
                                    }
                                ),
                            }
                        ],
                        "_meta": {"decision": "BLOCK", "executed": False},
                    },
                )

        user_request = str(
            shield_ctx.get("user_request")
            or f"Execute {tool_name}.{operation} via Remote MCP client"
        ).strip()
        data_sources_raw = shield_ctx.get("data_sources") or []
        data_sources: List[DataSourceContextItem] = []
        for ds in data_sources_raw:
            if isinstance(ds, dict):
                data_sources.append(DataSourceContextItem(**ds))

        effective_request_id = (
            str(shield_ctx.get("request_id") or x_request_id or "").strip()
            or f"mcp-{uuid.uuid4()}"
        )

        gateway_req = GatewayToolCallRequest(
            request_id=effective_request_id,
            idempotency_key=shield_ctx.get("idempotency_key"),
            tool_name=tool_name,
            operation=operation,
            arguments=raw_args,
            context=ToolCallContext(
                user_request=user_request[:3900],
                session_id=shield_ctx.get("session_id"),
                data_sources=data_sources,
                influencing_text=str(shield_ctx.get("influencing_text") or ""),
                parent_provenance_ids=list(shield_ctx.get("parent_provenance_ids") or []),
            ),
        )

        try:
            gw_result = _process_gateway_request(
                db,
                agent=agent,
                payload=gateway_req,
                execute_if_allowed=True,
                x_request_timestamp=x_request_timestamp,
                x_request_signature=x_request_signature,
                raw_api_key=raw_api_key,
            )
        except HTTPException:
            raise
        except Exception as exc:
            # Fail closed on unexpected internal errors
            db.rollback()
            db.add(
                AuditLog(
                    organization_id=agent.organization_id,
                    event_type="MCP_GATEWAY_FAIL_CLOSED",
                    actor_user_id=agent.owner_user_id,
                    tool_name=tool_name,
                    operation=operation,
                    decision="BLOCK",
                    risk_level="CRITICAL",
                    origin_source="SYSTEM_POLICY",
                    explanation=f"Fail-closed BLOCK triggered in Remote MCP due to gateway error: {type(exc).__name__}",
                    details={"agent_id": agent.id},
                )
            )
            db.commit()
            return _jsonrpc_ok(
                req_id,
                {
                    "isError": True,
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "decision": "BLOCK",
                                    "executed": False,
                                    "reason": "Gateway evaluation failed closed; protected tool did not execute.",
                                }
                            ),
                        }
                    ],
                    "_meta": {"decision": "BLOCK", "executed": False},
                },
            )

        if is_external_traffic:
            record_external_connector_telemetry(
                db,
                agent,
                event_kind="tool_call",
                client_name=user_agent,
                client_ip=client_ip,
                protocol_version=header_protocol_version,
            )
            db.commit()

        decision = gw_result.get("decision", "BLOCK")
        raw_exec_result = gw_result.get("execution_result")
        safe_exec_result = (
            redact_sensitive_payload(raw_exec_result) if raw_exec_result is not None else None
        )
        text_summary = redact_secrets(
            json.dumps(
                {
                    "decision": decision,
                    "action_id": gw_result.get("action_id"),
                    "executed": gw_result.get("executed", False),
                    "execution_status": gw_result.get("execution_status"),
                    "approval_request_id": gw_result.get("approval_request_id"),
                    "risk_level": gw_result.get("risk_level"),
                    "risk_score": gw_result.get("risk_score"),
                    "reason": gw_result.get("reason"),
                    "audit_reference": gw_result.get("audit_reference"),
                    "result": safe_exec_result,
                },
                default=str,
            )
        )

        # Output safety scan on tool execution payload
        if safe_exec_result is not None:
            out_findings = SensitiveDataDetector.scan_text(json.dumps(safe_exec_result, default=str))
            if out_findings:
                db.add(
                    AuditLog(
                        organization_id=agent.organization_id,
                        event_type="MCP_OUTPUT_REDACTED",
                        actor_user_id=agent.owner_user_id,
                        action_code=gw_result.get("action_id"),
                        tool_name=tool_name,
                        operation=operation,
                        decision=decision,
                        risk_level="MEDIUM",
                        origin_source="SYSTEM_POLICY",
                        explanation="Redacted sensitive fields from Remote MCP tool output before client return.",
                        details={"finding_count": len(out_findings)},
                    )
                )
                db.commit()

        return _jsonrpc_ok(
            req_id,
            {
                "content": [{"type": "text", "text": text_summary}],
                "isError": decision == "BLOCK",
                "structuredContent": {
                    "decision": decision,
                    "action_id": gw_result.get("action_id"),
                    "tool_call_id": gw_result.get("tool_call_id"),
                    "approval_request_id": gw_result.get("approval_request_id"),
                    "executed": gw_result.get("executed", False),
                    "execution_status": gw_result.get("execution_status"),
                    "reason": gw_result.get("reason"),
                    "audit_reference": gw_result.get("audit_reference"),
                    "result": safe_exec_result,
                },
                "_meta": {
                    "decision": decision,
                    "action_id": gw_result.get("action_id"),
                    "tool_call_id": gw_result.get("tool_call_id"),
                    "approval_request_id": gw_result.get("approval_request_id"),
                    "risk_level": gw_result.get("risk_level"),
                    "risk_score": gw_result.get("risk_score"),
                    "audit_reference": gw_result.get("audit_reference"),
                    "executed": gw_result.get("executed", False),
                },
            },
        )

    return _jsonrpc_err(req_id, -32601, f"Unsupported MCP method '{method}'.")
