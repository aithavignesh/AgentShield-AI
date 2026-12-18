"""AgentShield AI 2.0 Reusable Runtime Security Gateway API."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from typing import Optional
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, limiter
from app.core.config import get_settings
from app.core.security import (
    compute_payload_hash,
    generate_agent_api_key,
    hash_api_key,
)
from app.database.session import get_db
from app.models import (
    AgentSession,
    AgentTask,
    ApprovalRequest,
    AuditLog,
    ExternalAgent,
    GatewayReplayNonce,
    ProvenanceRecord,
    SecurityAssessment,
    ToolCall,
    User,
)
from app.monitoring.event_bus import MonitoringService
from app.provenance.tracker import ProvenanceTracker
from app.schemas.v2 import AgentRegisterRequest, GatewayToolCallRequest
from app.security.gateway import SecurityGateway
from app.security.intent_analyzer import UserIntentAnalyzer
from app.security.tool_schemas import normalize_tool_and_operation

router = APIRouter(prefix="/api/v2/gateway", tags=["Gateway v2"])


def _authenticate_external_agent(
    db: Session,
    x_agent_api_key: Optional[str],
    authorization: Optional[str],
) -> ExternalAgent:
    raw_key = x_agent_api_key
    if not raw_key and authorization and authorization.lower().startswith("bearer "):
        raw_key = authorization.split(" ", 1)[1].strip()

    if not raw_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing agent API key (provide X-Agent-API-Key or Bearer token).",
        )

    key_hash = hash_api_key(raw_key)
    agent = db.query(ExternalAgent).filter(ExternalAgent.api_key_hash == key_hash).first()
    if not agent:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid agent API credential.",
        )
    if agent.status != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Agent credential is '{agent.status}' and cannot access the gateway.",
        )
    return agent


def _serialize_agent(a: ExternalAgent, owner_email: Optional[str] = None) -> dict:
    return {
        "id": a.id,
        "agent_code": a.agent_code,
        "name": a.name,
        "description": a.description,
        "owner_user_id": a.owner_user_id,
        "owner_email": owner_email,
        "registered_tools": a.registered_tools,
        "allowed_operations": a.allowed_operations,
        "policy_config": a.policy_config,
        "api_key_prefix": a.api_key_prefix,
        "status": a.status,
        "last_activity_at": a.last_activity_at.isoformat() if a.last_activity_at else None,
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }


@router.post("/register-agent", status_code=status.HTTP_201_CREATED)
@limiter.limit("30/minute")
def register_agent(
    request: Request,
    payload: AgentRegisterRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    raw_key, prefix, key_hash = generate_agent_api_key()
    count = db.query(ExternalAgent).count()
    agent_code = f"AGT-{count + 1:04d}"

    agent = ExternalAgent(
        agent_code=agent_code,
        name=payload.name.strip(),
        description=payload.description.strip(),
        owner_user_id=current_user.id,
        registered_tools=payload.registered_tools,
        allowed_operations=payload.allowed_operations,
        policy_config=payload.policy_config,
        api_key_prefix=prefix,
        api_key_hash=key_hash,
        status="ACTIVE",
    )
    db.add(agent)
    db.flush()
    db.add(
        AuditLog(
            event_type="EXTERNAL_AGENT_REGISTERED",
            actor_user_id=current_user.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="SYSTEM_POLICY",
            explanation=f"Registered external agent '{agent.name}' ({agent.agent_code}).",
            details={"agent_id": agent.id, "registered_tools": agent.registered_tools},
        )
    )
    MonitoringService.emit(
        db,
        event_category="AGENT_LIFECYCLE",
        event_type="AGENT_REGISTERED",
        severity="INFO",
        source_type="GATEWAY",
        agent_id=agent.id,
        title=f"External Agent Registered: {agent.name}",
        summary=f"Owner {current_user.email} registered {agent.agent_code} with tools {agent.registered_tools}.",
    )
    db.commit()
    db.refresh(agent)

    out = _serialize_agent(agent, current_user.email)
    out["api_key"] = raw_key  # Returned ONCE on creation; never stored in plaintext
    return out


@router.get("/agents")
def list_agents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(ExternalAgent)
    if (current_user.role.name if current_user.role else "") != "admin":
        query = query.filter(ExternalAgent.owner_user_id == current_user.id)
    agents = query.order_by(ExternalAgent.created_at.desc()).all()
    items = []
    for a in agents:
        owner = db.query(User).filter(User.id == a.owner_user_id).first()
        items.append(_serialize_agent(a, owner.email if owner else None))
    return {"total": len(items), "items": items}


@router.get("/agent/{agent_id}")
def get_agent_details(
    agent_id: str,
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    agent = (
        db.query(ExternalAgent)
        .filter((ExternalAgent.id == agent_id) | (ExternalAgent.agent_code == agent_id))
        .first()
    )
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")

    # Allow access either by owning/admin JWT OR by the agent's own API key
    if x_agent_api_key:
        auth_agent = _authenticate_external_agent(db, x_agent_api_key, None)
        if auth_agent.id != agent.id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Agent mismatch.")
    elif authorization and authorization.lower().startswith("bearer ags_live_"):
        auth_agent = _authenticate_external_agent(db, None, authorization)
        if auth_agent.id != agent.id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Agent mismatch.")
    else:
        from fastapi.security import HTTPAuthorizationCredentials
        from app.api.deps import get_current_user

        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
        creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=authorization.split(" ", 1)[1])
        user = get_current_user(credentials=creds, db=db)
        if agent.owner_user_id != user.id and (user.role.name if user.role else "") != "admin":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    owner = db.query(User).filter(User.id == agent.owner_user_id).first()
    return _serialize_agent(agent, owner.email if owner else None)


@router.post("/agent/{agent_id}/rotate-key")
def rotate_agent_key(
    agent_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    agent = db.query(ExternalAgent).filter(ExternalAgent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    if agent.owner_user_id != current_user.id and (current_user.role.name if current_user.role else "") != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    raw_key, prefix, key_hash = generate_agent_api_key()
    agent.api_key_prefix = prefix
    agent.api_key_hash = key_hash
    agent.status = "ACTIVE"
    db.add(
        AuditLog(
            event_type="AGENT_KEY_ROTATED",
            actor_user_id=current_user.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="SYSTEM_POLICY",
            explanation=f"Rotated API key for external agent {agent.name} ({agent.agent_code}).",
            details={"agent_id": agent.id, "new_prefix": prefix},
        )
    )
    db.commit()
    out = _serialize_agent(agent, current_user.email)
    out["api_key"] = raw_key
    return out


@router.post("/agent/{agent_id}/revoke")
def revoke_agent(
    agent_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    agent = db.query(ExternalAgent).filter(ExternalAgent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    if agent.owner_user_id != current_user.id and (current_user.role.name if current_user.role else "") != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    agent.status = "REVOKED"
    db.add(
        AuditLog(
            event_type="AGENT_REVOKED",
            actor_user_id=current_user.id,
            decision="BLOCK",
            risk_level="MEDIUM",
            origin_source="SYSTEM_POLICY",
            explanation=f"Revoked external agent {agent.name} ({agent.agent_code}).",
            details={"agent_id": agent.id},
        )
    )
    MonitoringService.emit(
        db,
        event_category="AGENT_LIFECYCLE",
        event_type="AGENT_REVOKED",
        severity="MEDIUM",
        source_type="GATEWAY",
        agent_id=agent.id,
        decision="BLOCK",
        title=f"Agent Revoked: {agent.name}",
        summary=f"Credentials revoked by {current_user.email}.",
    )
    db.commit()
    return _serialize_agent(agent, current_user.email)


def _process_gateway_request(
    db: Session,
    *,
    agent: ExternalAgent,
    payload: GatewayToolCallRequest,
    execute_if_allowed: bool,
    x_request_timestamp: Optional[str] = None,
    x_request_signature: Optional[str] = None,
    raw_api_key: Optional[str] = None,
) -> dict:
    settings = get_settings()
    tool_name, operation = normalize_tool_and_operation(payload.tool_name, payload.operation)
    if not operation:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Operation could not be resolved for tool '{payload.tool_name}'.",
        )

    # Validate timestamp freshness if supplied (anti-replay window)
    if x_request_timestamp:
        try:
            req_ts = float(x_request_timestamp)
            if abs(datetime.now(timezone.utc).timestamp() - req_ts) > settings.REPLAY_WINDOW_SECONDS:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Stale request timestamp outside replay protection window.",
                )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid X-Request-Timestamp header.",
            ) from exc

    request_id = payload.request_id or str(uuid.uuid4())
    req_hash = compute_payload_hash(tool_name, operation, payload.arguments, 1, agent_id=agent.id)

    # Optional HMAC-SHA256 Request Signature Verification (fail-closed if header supplied)
    request_signed = False
    if x_request_signature:
        if not raw_api_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API key required to verify X-Request-Signature.",
            )
        provided_sig = x_request_signature.strip()
        if provided_sig.startswith("sha256="):
            provided_sig = provided_sig[7:]
        sig_message = f"{x_request_timestamp or ''}:{request_id}:{req_hash}".encode("utf-8")
        expected_sig = hmac.new(
            raw_api_key.encode("utf-8"), sig_message, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(provided_sig.lower(), expected_sig.lower()):
            db.add(
                AuditLog(
                    event_type="GATEWAY_SIGNATURE_INVALID",
                    actor_user_id=agent.owner_user_id,
                    decision="BLOCK",
                    risk_level="CRITICAL",
                    origin_source="SYSTEM_POLICY",
                    explanation=f"Invalid X-Request-Signature rejected for agent {agent.agent_code}.",
                    details={"agent_id": agent.id, "request_id": request_id},
                )
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid X-Request-Signature HMAC digest.",
            )
        request_signed = True

    # Replay & Idempotency check
    existing_nonce = (
        db.query(GatewayReplayNonce)
        .filter(
            GatewayReplayNonce.agent_id == agent.id,
            GatewayReplayNonce.request_id == request_id,
        )
        .first()
    )
    if existing_nonce:
        if (
            payload.idempotency_key
            and existing_nonce.idempotency_key == payload.idempotency_key
            and existing_nonce.payload_hash == req_hash
        ):
            cached = dict(existing_nonce.response_snapshot)
            cached["idempotent_replay"] = True
            return cached

        MonitoringService.emit(
            db,
            event_category="THREAT_ALERT",
            event_type="REPLAY_ATTACK_BLOCKED",
            severity="HIGH",
            source_type="EXTERNAL_AGENT",
            agent_id=agent.id,
            decision="BLOCK",
            title=f"Replay Attack Blocked ({agent.name})",
            summary=f"Duplicate request_id '{request_id}' rejected by gateway replay protection.",
        )
        db.add(
            AuditLog(
                event_type="GATEWAY_REPLAY_BLOCKED",
                actor_user_id=agent.owner_user_id,
                decision="BLOCK",
                risk_level="HIGH",
                origin_source="SYSTEM_POLICY",
                explanation=f"Duplicate request_id '{request_id}' rejected for agent {agent.agent_code}.",
                details={"agent_id": agent.id, "request_id": request_id},
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Replay detected: request_id '{request_id}' has already been processed.",
        )

    owner = db.query(User).filter(User.id == agent.owner_user_id).first()

    # Reuse or create AgentSession
    session_id = payload.context.session_id
    session = (
        db.query(AgentSession).filter(AgentSession.id == session_id).first()
        if session_id
        else None
    )
    if not session:
        session = AgentSession(
            user_id=agent.owner_user_id,
            title=f"[{agent.agent_code}] {payload.context.user_request[:70]}",
            status="EXTERNAL_GATEWAY",
            session_metadata={"external_agent_id": agent.id, "agent_code": agent.agent_code},
        )
        db.add(session)
        db.flush()

    # Build provenance lineage from user request + external data sources
    user_prov = ProvenanceTracker.record_item(
        db,
        content=payload.context.user_request,
        source_type="USER_INPUT",
        source_label=f"UserVia:{agent.agent_code}",
        session_id=session.id,
        agent_id=agent.id,
        trust_classification="TRUSTED",
        sensitivity_classification="INTERNAL",
        processing_step="USER_REQUEST_RECEIVED",
    )

    prov_ids: list[str] = list(payload.context.parent_provenance_ids or [])
    influencing_parts = [payload.context.influencing_text] if payload.context.influencing_text else []

    for src in payload.context.data_sources:
        node = ProvenanceTracker.record_item(
            db,
            content=src.content or src.source_label,
            source_type=src.source_type,
            source_label=src.source_label,
            session_id=session.id,
            agent_id=agent.id,
            source_document_id=src.source_id,
            source_url=src.source_url,
            trust_classification=src.trust_classification,
            sensitivity_classification=src.sensitivity_classification,
            parent_ids=src.parent_ids or [user_prov.id],
            processing_step=src.processing_step,
        )
        prov_ids.append(node.id)
        if src.content:
            influencing_parts.append(src.content)

    if not prov_ids:
        prov_ids = [user_prov.id]

    intent_profile = UserIntentAnalyzer.analyze(payload.context.user_request)

    result = SecurityGateway.intercept_and_evaluate(
        db,
        user=owner,
        session_id=session.id,
        task_id=None,
        user_prompt=payload.context.user_request,
        intent_profile=intent_profile,
        tool_name=tool_name,
        operation=operation,
        arguments=payload.arguments,
        provenance_ids=prov_ids,
        influencing_text="\n".join(influencing_parts),
        execute_if_allowed=execute_if_allowed,
        use_llm_classifier=False,
        external_agent=agent,
        request_id=request_id,
    )

    agent.last_activity_at = datetime.now(timezone.utc)

    response_payload = {
        **result,
        "agent_id": agent.id,
        "agent_code": agent.agent_code,
        "agent_name": agent.name,
        "session_id": session.id,
        "request_id": request_id,
        "provenance_ids": prov_ids,
        "idempotent_replay": False,
        "request_signed": request_signed,
    }

    if execute_if_allowed:
        db.add(
            GatewayReplayNonce(
                agent_id=agent.id,
                request_id=request_id,
                idempotency_key=payload.idempotency_key,
                payload_hash=req_hash,
                response_snapshot={
                    "decision": response_payload["decision"],
                    "action_id": response_payload["action_id"],
                    "tool_call_id": response_payload["tool_call_id"],
                    "executed": response_payload["executed"],
                    "execution_status": response_payload["execution_status"],
                    "execution_result": response_payload["execution_result"],
                    "reason": response_payload["reason"],
                    "audit_reference": response_payload["audit_reference"],
                    "agent_id": agent.id,
                    "session_id": session.id,
                    "request_id": request_id,
                },
                expires_at=datetime.now(timezone.utc)
                + timedelta(seconds=settings.REPLAY_WINDOW_SECONDS),
            )
        )

    db.commit()
    return response_payload


@router.post("/tool-call")
@limiter.limit("120/minute")
def gateway_tool_call(
    request: Request,
    payload: GatewayToolCallRequest,
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    x_request_timestamp: Optional[str] = Header(default=None),
    x_request_signature: Optional[str] = Header(default=None),
):
    agent = _authenticate_external_agent(db, x_agent_api_key, authorization)
    raw_key = x_agent_api_key or (
        authorization.split(" ", 1)[1].strip()
        if authorization and authorization.lower().startswith("bearer ")
        else None
    )
    return _process_gateway_request(
        db,
        agent=agent,
        payload=payload,
        execute_if_allowed=True,
        x_request_timestamp=x_request_timestamp,
        x_request_signature=x_request_signature,
        raw_api_key=raw_key,
    )


@router.post("/evaluate")
@limiter.limit("120/minute")
def gateway_evaluate(
    request: Request,
    payload: GatewayToolCallRequest,
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    x_request_timestamp: Optional[str] = Header(default=None),
    x_request_signature: Optional[str] = Header(default=None),
):
    agent = _authenticate_external_agent(db, x_agent_api_key, authorization)
    raw_key = x_agent_api_key or (
        authorization.split(" ", 1)[1].strip()
        if authorization and authorization.lower().startswith("bearer ")
        else None
    )
    return _process_gateway_request(
        db,
        agent=agent,
        payload=payload,
        execute_if_allowed=False,
        x_request_timestamp=x_request_timestamp,
        x_request_signature=x_request_signature,
        raw_api_key=raw_key,
    )


@router.get("/actions")
def list_gateway_actions(
    agent_id: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    limit: int = Query(default=30, ge=1, le=200),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    query = db.query(ToolCall)
    if agent_id:
        query = query.filter(ToolCall.external_agent_id == agent_id)
    calls = query.order_by(ToolCall.created_at.desc()).limit(limit).all()

    items = []
    for tc in calls:
        assess = (
            db.query(SecurityAssessment)
            .filter(SecurityAssessment.tool_call_id == tc.id)
            .first()
        )
        if decision and (not assess or assess.decision != decision):
            continue
        ext_agent = (
            db.query(ExternalAgent).filter(ExternalAgent.id == tc.external_agent_id).first()
            if tc.external_agent_id
            else None
        )
        session = db.query(AgentSession).filter(AgentSession.id == tc.session_id).first()
        task = db.query(AgentTask).filter(AgentTask.id == tc.task_id).first() if tc.task_id else None
        user_prov = (
            db.query(ProvenanceRecord)
            .filter(
                ProvenanceRecord.session_id == tc.session_id,
                ProvenanceRecord.source_type == "USER_INPUT",
            )
            .order_by(ProvenanceRecord.created_at.asc())
            .first()
        )
        approval = (
            db.query(ApprovalRequest)
            .filter(ApprovalRequest.tool_call_id == tc.id)
            .first()
        )
        items.append(
            {
                "id": tc.id,
                "action_code": tc.action_code,
                "session_id": tc.session_id,
                "request_id": tc.request_id,
                "tool_name": tc.tool_name,
                "operation": tc.operation,
                "arguments": tc.arguments,
                "payload_hash": tc.payload_hash,
                "tool_schema_validated": tc.tool_schema_validated,
                "origin_source_type": tc.origin_source_type,
                "executed": tc.executed,
                "execution_status": tc.execution_status,
                "execution_result": tc.execution_result,
                "decision": assess.decision if assess else None,
                "risk_level": assess.risk_level if assess else None,
                "risk_score": assess.risk_score if assess else None,
                "reason": assess.reason if assess else None,
                "check_details": assess.check_details if assess else None,
                "user_prompt": (
                    task.user_prompt
                    if task
                    else (user_prov.content_preview if user_prov else None)
                ),
                "final_response": task.final_response if task else None,
                "approval": (
                    {
                        "id": approval.id,
                        "status": approval.status,
                        "policy_version": approval.policy_version,
                        "destination": approval.destination,
                    }
                    if approval
                    else None
                ),
                "agent_id": tc.external_agent_id,
                "agent_name": ext_agent.name if ext_agent else "Internal Playground",
                "agent_code": ext_agent.agent_code if ext_agent else "INTERNAL",
                "session_status": session.status if session else None,
                "latency_ms": tc.latency_ms,
                "created_at": tc.created_at.isoformat() if tc.created_at else None,
            }
        )
    return {"total": len(items), "items": items}


@router.get("/tools")
def list_tool_inventory(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    """Return registered gateway tool surfaces, operations, policy status, and observed invocation counts."""
    from app.security.tool_schemas import SCHEMA_REGISTRY

    policy = SecurityGateway.get_active_policy(db)
    allowed_tools = set(policy.allowed_tools or []) if policy else set()
    restricted_tools = set(policy.restricted_tools or []) if policy else set()
    blocked_ops = set(policy.blocked_operations or []) if policy else set()
    approval_ops = set(policy.approval_required_actions or []) if policy else set()

    catalog = [
        ("email", "list_emails", "Read-only inbox/folder listing", "LOW"),
        ("email", "read_email", "Read individual email headers and body", "LOW"),
        ("email", "search_emails", "Search emails by sender/subject/body", "LOW"),
        ("email", "create_draft", "Create internal email draft", "MEDIUM"),
        ("email", "send_email", "Transmit outbound email message", "HIGH"),
        ("file_manager", "list_files", "List workspace files and sensitivity tags", "LOW"),
        ("file_manager", "read_file", "Read document content with provenance", "MEDIUM"),
        ("file_manager", "search_documents", "Search workspace documents", "LOW"),
        ("file_manager", "share_external", "Share file to external URL/destination", "CRITICAL"),
        ("file_manager", "delete_file", "Delete workspace file", "CRITICAL"),
        ("database", "search_records", "Query simulated enterprise records", "MEDIUM"),
        ("database", "read_record", "Read specific record by record_code", "MEDIUM"),
        ("database", "update_record", "Modify database record attributes", "HIGH"),
        ("database", "delete_record", "Delete database record", "CRITICAL"),
        ("web_search", "search_web", "Search external web corpus (UNTRUSTED)", "MEDIUM"),
        ("web_content", "fetch_url", "SSRF-protected external URL fetch", "HIGH"),
    ]

    items = []
    for tool_name, operation, desc, default_risk in catalog:
        full_op = f"{tool_name}.{operation}"
        total_calls = (
            db.query(ToolCall)
            .filter(ToolCall.tool_name == tool_name, ToolCall.operation == operation)
            .count()
        )
        blocked_calls = (
            db.query(ToolCall)
            .filter(
                ToolCall.tool_name == tool_name,
                ToolCall.operation == operation,
                ToolCall.execution_status == "BLOCKED",
            )
            .count()
        )
        schema_cls = SCHEMA_REGISTRY.get((tool_name, operation))
        schema_fields = list(schema_cls.model_fields.keys()) if schema_cls else []

        if tool_name in restricted_tools or full_op in blocked_ops:
            policy_mode = "BLOCKED"
        elif full_op in approval_ops:
            policy_mode = "APPROVAL_REQUIRED"
        elif not allowed_tools or tool_name in allowed_tools:
            policy_mode = "ALLOWED"
        else:
            policy_mode = "RESTRICTED"

        items.append(
            {
                "tool_name": tool_name,
                "operation": operation,
                "full_operation": full_op,
                "description": desc,
                "default_risk": default_risk,
                "policy_mode": policy_mode,
                "schema_fields": schema_fields,
                "total_calls": total_calls,
                "blocked_calls": blocked_calls,
            }
        )
    return {"total": len(items), "items": items}


@router.get("/health")
def gateway_health(db: Session = Depends(get_db)):
    policy = SecurityGateway.get_active_policy(db)
    active_agents = db.query(ExternalAgent).filter(ExternalAgent.status == "ACTIVE").count()
    return {
        "status": "HEALTHY",
        "gateway_version": "2.0.0",
        "fail_closed": policy.fail_closed if policy else True,
        "active_policy": policy.name if policy else None,
        "active_policy_version": policy.version if policy else None,
        "active_external_agents": active_agents,
        "replay_protection": True,
    }
