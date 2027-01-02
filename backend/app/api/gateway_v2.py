"""AgentShield AI 2.0 Reusable Runtime Security Gateway API."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from typing import Optional
import uuid

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query, Request, status
import jwt
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import (
    assert_same_tenant,
    get_current_user,
    limiter,
    require_recent_reauth,
    require_tenant_id,
)
from app.core.config import get_settings
from app.core.security import (
    compute_payload_hash,
    decode_agent_session_token,
    generate_agent_api_key,
    hash_api_key,
    mint_agent_session_token,
)
from app.database.session import get_db
from app.database.tenant_rls import set_session_tenant_context, system_rls_context
from app.models import (
    AgentCommunicationRule,
    AgentSession,
    AgentTask,
    ApprovalRequest,
    AuditLog,
    Department,
    ExternalAgent,
    GatewayReplayNonce,
    Organization,
    OrganizationMembership,
    ProvenanceRecord,
    RevokedAgentToken,
    SecurityAssessment,
    ToolCall,
    User,
)
from app.monitoring.event_bus import MonitoringService
from app.provenance.tracker import ProvenanceTracker
from app.schemas.v2 import (
    AgentCommRuleCreateRequest,
    AgentHandoffRequest,
    AgentKeyRotateRequest,
    AgentLimitsUpdateRequest,
    AgentRegisterRequest,
    AgentSuspendRequest,
    AgentTokenExchangeRequest,
    AgentTokenRevokeRequest,
    GatewayToolCallRequest,
    ToolOutputScanRequest,
)
from app.security.gateway import SecurityGateway
from app.security.injection_detector import PromptInjectionDetector
from app.security.intent_analyzer import UserIntentAnalyzer
from app.security.sensitive_detector import SensitiveDataDetector
from app.security.tool_schemas import normalize_tool_and_operation

router = APIRouter(prefix="/api/v2/gateway", tags=["Gateway v2"])


def _record_failed_agent_auth(
    db: Session,
    *,
    event_type: str,
    reason: str,
    agent: Optional[ExternalAgent] = None,
    organization_id: Optional[str] = None,
    details: Optional[dict] = None,
) -> None:
    """Persist failed agent authentication monitoring telemetry even before raising HTTP 401/403."""
    now = datetime.now(timezone.utc)
    target_org = (agent.organization_id if agent else None) or organization_id
    with system_rls_context(db, reason="agent_auth_failure_audit"):
        if agent is not None:
            agent.failed_auth_count = int(agent.failed_auth_count or 0) + 1
            agent.last_auth_failure_at = now
        if target_org:
            MonitoringService.emit(
                db,
                event_category="THREAT_ALERT",
                event_type=event_type,
                severity="HIGH",
                source_type="GATEWAY",
                agent_id=agent.id if agent else None,
                organization_id=target_org,
                decision="BLOCK",
                title=f"Agent Auth Failure: {event_type}",
                summary=reason,
            )
            db.add(
                AuditLog(
                    organization_id=target_org,
                    event_type=event_type,
                    actor_user_id=agent.owner_user_id if agent else None,
                    decision="BLOCK",
                    risk_level="HIGH",
                    origin_source="SYSTEM_POLICY",
                    explanation=reason,
                    details=details or {},
                )
            )
        db.commit()


def _authenticate_external_agent(
    db: Session,
    x_agent_api_key: Optional[str],
    authorization: Optional[str],
    x_organization_id: Optional[str] = None,
    x_agent_token: Optional[str] = None,
) -> ExternalAgent:
    raw_token = (x_agent_token or "").strip() or None
    raw_key = (x_agent_api_key or "").strip() or None
    if not raw_key and not raw_token and authorization and authorization.lower().startswith("bearer "):
        candidate = authorization.split(" ", 1)[1].strip()
        if candidate.startswith("ags_live_") or candidate.count(".") != 2:
            raw_key = candidate
        else:
            raw_token = candidate

    if not raw_key and not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing agent credential (provide X-Agent-API-Key, X-Agent-Token, or Bearer token).",
        )

    now = datetime.now(timezone.utc)
    agent: Optional[ExternalAgent] = None
    secret_material: str = ""

    with system_rls_context(db, reason="agent_credential_auth"):
        if raw_token:
            try:
                tok_payload = decode_agent_session_token(raw_token)
            except jwt.PyJWTError as exc:
                _record_failed_agent_auth(
                    db,
                    event_type="AGENT_TOKEN_INVALID",
                    reason=f"Rejected invalid/expired short-lived agent token: {exc}",
                    organization_id=x_organization_id,
                )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or expired agent session token.",
                ) from exc

            agent_id = tok_payload.get("sub")
            jti = tok_payload.get("jti", "")
            tok_kv = int(tok_payload.get("kv", 0))
            tok_org = tok_payload.get("org_id") or ""
            agent = db.query(ExternalAgent).filter(ExternalAgent.id == agent_id).first()
            if not agent:
                _record_failed_agent_auth(
                    db,
                    event_type="AGENT_TOKEN_UNKNOWN_AGENT",
                    reason="Short-lived agent token references nonexistent agent.",
                    organization_id=tok_org or x_organization_id,
                )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid agent session token.",
                )
            revoked = db.query(RevokedAgentToken).filter(RevokedAgentToken.jti == jti).first()
            if revoked or tok_kv != int(agent.key_version or 1):
                _record_failed_agent_auth(
                    db,
                    agent=agent,
                    event_type="AGENT_TOKEN_REVOKED",
                    reason=f"Rejected revoked or rotated-key agent token (jti={jti}).",
                )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Agent session token has been revoked or superseded by key rotation.",
                )
            if tok_org != (agent.organization_id or ""):
                _record_failed_agent_auth(
                    db,
                    agent=agent,
                    event_type="CROSS_TENANT_KEY_MISUSE",
                    reason="Agent token tenant binding mismatch.",
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Agent token organization binding mismatch.",
                )
            secret_material = raw_token
        else:
            key_hash = hash_api_key(raw_key)
            agent = db.query(ExternalAgent).filter(ExternalAgent.api_key_hash == key_hash).first()
            if not agent:
                _record_failed_agent_auth(
                    db,
                    event_type="AGENT_AUTH_FAILED",
                    reason="Invalid agent API credential presented to gateway.",
                    organization_id=x_organization_id,
                    details={"prefix": raw_key[:12] if raw_key else ""},
                )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid agent API credential.",
                )
            secret_material = raw_key

        if agent.api_key_expires_at is not None:
            exp_dt = (
                agent.api_key_expires_at
                if agent.api_key_expires_at.tzinfo
                else agent.api_key_expires_at.replace(tzinfo=timezone.utc)
            )
            if now > exp_dt:
                _record_failed_agent_auth(
                    db,
                    agent=agent,
                    event_type="AGENT_CREDENTIAL_EXPIRED",
                    reason=f"Agent {agent.agent_code} API credential expired at {exp_dt.isoformat()}.",
                )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Agent API credential has expired; rotate API key to renew access.",
                )

        if agent.organization_id:
            org = db.query(Organization).filter(Organization.id == agent.organization_id).first()
            if not org or not org.is_active:
                _record_failed_agent_auth(
                    db,
                    agent=agent,
                    event_type="AGENT_ORG_INACTIVE",
                    reason=f"Owning organization for {agent.agent_code} is inactive.",
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Owning organization is inactive.",
                )

        if x_organization_id and x_organization_id.strip() != (agent.organization_id or ""):
            _record_failed_agent_auth(
                db,
                agent=agent,
                event_type="CROSS_TENANT_KEY_MISUSE",
                reason=f"Cross-tenant X-Organization-ID '{x_organization_id}' mismatch for {agent.agent_code}.",
                details={"spoofed_org_id": x_organization_id},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-tenant API key misuse denied: credential is bound to another organization.",
            )

        if agent.status != "ACTIVE" or agent.execution_state == "REVOKED":
            _record_failed_agent_auth(
                db,
                agent=agent,
                event_type="AGENT_REVOKED_ACCESS_ATTEMPT",
                reason=f"Blocked call using revoked/inactive credential for {agent.agent_code}.",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Agent credential is '{agent.status}' ({agent.execution_state}) and cannot access the gateway.",
            )

    # Lock database session RLS strictly to the agent's verified owning organization
    set_session_tenant_context(db, agent.organization_id, bypass=False)
    agent._auth_secret_material = secret_material
    return agent


def _can_manage_all_agents(user: User) -> bool:
    role_name = user.active_role_name
    perms = user.effective_permissions or {}
    return role_name in {
        "admin",
        "organization_owner",
        "org_owner",
        "company_administrator",
        "company_admin",
        "security_administrator",
        "security_admin",
    } or bool(perms.get("can_manage_organization") or perms.get("can_manage_policies"))


def _assert_agent_access(agent: ExternalAgent, current_user: User) -> None:
    tenant_id = require_tenant_id(current_user)
    assert_same_tenant(agent.organization_id, tenant_id, "Cross-tenant agent access denied.")
    if agent.owner_user_id != current_user.id and not _can_manage_all_agents(current_user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")


def _next_agent_code(db: Session) -> str:
    with system_rls_context(db, reason="next_agent_code"):
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(734912855)"))
        seq = db.query(ExternalAgent).count() + 1
        candidate = f"AGT-{seq:04d}"
        while db.query(ExternalAgent).filter(ExternalAgent.agent_code == candidate).first():
            seq += 1
            candidate = f"AGT-{seq:04d}"
        return candidate


def _serialize_agent(a: ExternalAgent, owner_email: Optional[str] = None) -> dict:
    return {
        "id": a.id,
        "agent_code": a.agent_code,
        "name": a.name,
        "description": a.description,
        "owner_user_id": a.owner_user_id,
        "owner_email": owner_email,
        "organization_id": a.organization_id,
        "department_id": a.department_id,
        "registered_tools": a.registered_tools,
        "allowed_operations": a.allowed_operations,
        "policy_config": a.policy_config,
        "api_key_prefix": a.api_key_prefix,
        "key_version": int(getattr(a, "key_version", 1) or 1),
        "api_key_expires_at": a.api_key_expires_at.isoformat() if getattr(a, "api_key_expires_at", None) else None,
        "last_rotated_at": a.last_rotated_at.isoformat() if getattr(a, "last_rotated_at", None) else None,
        "failed_auth_count": int(getattr(a, "failed_auth_count", 0) or 0),
        "status": a.status,
        "execution_state": a.execution_state or "ACTIVE",
        "trust_tier": a.trust_tier or "STANDARD",
        "can_delegate": bool(a.can_delegate),
        "rate_limit_per_minute": a.rate_limit_per_minute,
        "daily_tool_call_budget": a.daily_tool_call_budget,
        "calls_today": a.calls_today,
        "max_spending_usd": a.max_spending_usd,
        "spent_usd_today": a.spent_usd_today,
        "budget_reset_date": getattr(a, "budget_reset_date", None),
        "consecutive_blocks": a.consecutive_blocks,
        "max_consecutive_blocks": a.max_consecutive_blocks,
        "suspended_reason": a.suspended_reason,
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
    tenant_id = require_tenant_id(current_user)
    dept_id = payload.department_id or current_user.active_department_id
    if payload.department_id:
        dept = db.query(Department).filter(Department.id == payload.department_id).first()
        if not dept:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Department not found.")
        assert_same_tenant(dept.organization_id, tenant_id, "Cannot register agent under another tenant's department.")

    raw_key, prefix, key_hash = generate_agent_api_key()
    agent_code = _next_agent_code(db)
    ttl_days = payload.key_ttl_days or get_settings().DEFAULT_AGENT_KEY_TTL_DAYS
    expires_at = datetime.now(timezone.utc) + timedelta(days=ttl_days)

    agent = ExternalAgent(
        agent_code=agent_code,
        name=payload.name.strip(),
        description=payload.description.strip(),
        owner_user_id=current_user.id,
        organization_id=tenant_id,
        department_id=dept_id,
        registered_tools=payload.registered_tools,
        allowed_operations=payload.allowed_operations,
        policy_config=payload.policy_config,
        api_key_prefix=prefix,
        api_key_hash=key_hash,
        key_version=1,
        api_key_expires_at=expires_at,
        status="ACTIVE",
        execution_state="ACTIVE",
        trust_tier=payload.trust_tier,
        can_delegate=payload.can_delegate,
        rate_limit_per_minute=payload.rate_limit_per_minute,
        daily_tool_call_budget=payload.daily_tool_call_budget,
        max_spending_usd=payload.max_spending_usd,
    )
    db.add(agent)
    db.flush()
    db.add(
        AuditLog(
            event_type="EXTERNAL_AGENT_REGISTERED",
            actor_user_id=current_user.id,
            organization_id=tenant_id,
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
        organization_id=tenant_id,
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
    tenant_id = require_tenant_id(current_user)
    query = db.query(ExternalAgent).filter(ExternalAgent.organization_id == tenant_id)
    if not _can_manage_all_agents(current_user):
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
    x_agent_token: Optional[str] = Header(default=None),
    x_organization_id: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    is_agent_bearer = bool(
        authorization
        and authorization.lower().startswith("bearer ")
        and (
            authorization.split(" ", 1)[1].strip().startswith("ags_live_")
        )
    )
    if x_agent_api_key or x_agent_token or is_agent_bearer:
        agent = _authenticate_external_agent(
            db, x_agent_api_key, authorization, x_organization_id, x_agent_token
        )
        if agent.id != agent_id and agent.agent_code != agent_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Agent mismatch.")
    else:
        from fastapi.security import HTTPAuthorizationCredentials
        from app.api.deps import get_current_user

        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
        creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=authorization.split(" ", 1)[1])
        user = get_current_user(credentials=creds, x_organization_id=x_organization_id, db=db)
        agent = (
            db.query(ExternalAgent)
            .filter((ExternalAgent.id == agent_id) | (ExternalAgent.agent_code == agent_id))
            .first()
        )
        if not agent:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
        _assert_agent_access(agent, user)

    owner = db.query(User).filter(User.id == agent.owner_user_id).first()
    return _serialize_agent(agent, owner.email if owner else None)


@router.post("/token")
@limiter.limit("60/minute")
def issue_short_lived_agent_token(
    request: Request,
    payload: Optional[AgentTokenExchangeRequest] = Body(default=None),
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    x_organization_id: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """Exchange a valid long-lived agent API key for a short-lived signed agent session token."""
    agent = _authenticate_external_agent(db, x_agent_api_key, authorization, x_organization_id)
    ttl = payload.ttl_seconds if payload else get_settings().AGENT_TOKEN_TTL_SECONDS
    scopes = list(payload.scopes) if (payload and payload.scopes) else list(agent.registered_tools or [])
    token, jti, exp_ts = mint_agent_session_token(
        agent_id=agent.id,
        agent_code=agent.agent_code,
        organization_id=agent.organization_id,
        key_version=int(agent.key_version or 1),
        scopes=scopes,
        ttl_seconds=ttl,
    )
    db.add(
        AuditLog(
            organization_id=agent.organization_id,
            event_type="AGENT_SHORT_LIVED_TOKEN_ISSUED",
            actor_user_id=agent.owner_user_id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="SYSTEM_POLICY",
            explanation=f"Issued short-lived agent token (jti={jti}, key_version={agent.key_version}) for {agent.agent_code}.",
            details={"agent_id": agent.id, "jti": jti, "expires_at": exp_ts, "scopes": scopes},
        )
    )
    db.commit()
    return {
        "agent_token": token,
        "token_type": "agent_session",
        "jti": jti,
        "agent_id": agent.id,
        "organization_id": agent.organization_id,
        "key_version": int(agent.key_version or 1),
        "expires_at": exp_ts,
        "expires_in": max(30, min(int(ttl), 900)),
        "scopes": scopes,
    }


@router.post("/token/revoke")
def revoke_agent_token(
    payload: AgentTokenRevokeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_recent_reauth),
):
    """Immediately revoke a short-lived agent token by JTI (or bump key_version to revoke all)."""
    tenant_id = require_tenant_id(current_user)
    if not payload.token_jti:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="token_jti is required.")
    agent = (
        db.query(ExternalAgent)
        .filter(ExternalAgent.organization_id == tenant_id)
        .first()
    )
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No agent in active organization.")
    existing = db.query(RevokedAgentToken).filter(RevokedAgentToken.jti == payload.token_jti).first()
    if not existing:
        db.add(
            RevokedAgentToken(
                jti=payload.token_jti,
                agent_id=agent.id,
                organization_id=tenant_id,
                reason=payload.reason,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
        )
    db.add(
        AuditLog(
            organization_id=tenant_id,
            event_type="AGENT_TOKEN_REVOKED",
            actor_user_id=current_user.id,
            decision="BLOCK",
            risk_level="MEDIUM",
            origin_source="SYSTEM_POLICY",
            explanation=f"Revoked agent session token {payload.token_jti}: {payload.reason}",
            details={"jti": payload.token_jti},
        )
    )
    db.commit()
    return {"status": "revoked", "jti": payload.token_jti}


@router.post("/agent/{agent_id}/rotate-key")
def rotate_agent_key(
    agent_id: str,
    payload: Optional[AgentKeyRotateRequest] = Body(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_recent_reauth),
):
    agent = db.query(ExternalAgent).filter(ExternalAgent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    _assert_agent_access(agent, current_user)

    raw_key, prefix, key_hash = generate_agent_api_key()
    now = datetime.now(timezone.utc)
    ttl_days = (payload.key_ttl_days if payload and payload.key_ttl_days else None) or get_settings().DEFAULT_AGENT_KEY_TTL_DAYS
    agent.api_key_prefix = prefix
    agent.api_key_hash = key_hash
    agent.key_version = int(agent.key_version or 1) + 1
    agent.last_rotated_at = now
    agent.api_key_expires_at = now + timedelta(days=ttl_days)
    agent.status = "ACTIVE"
    agent.execution_state = "ACTIVE"
    db.add(
        AuditLog(
            event_type="AGENT_KEY_ROTATED",
            actor_user_id=current_user.id,
            organization_id=agent.organization_id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="SYSTEM_POLICY",
            explanation=f"Rotated API key for external agent {agent.name} ({agent.agent_code}) to key_version={agent.key_version}.",
            details={"agent_id": agent.id, "new_prefix": prefix, "key_version": agent.key_version},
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
    current_user: User = Depends(require_recent_reauth),
):
    agent = db.query(ExternalAgent).filter(ExternalAgent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    _assert_agent_access(agent, current_user)

    agent.status = "REVOKED"
    agent.execution_state = "REVOKED"
    agent.key_version = int(agent.key_version or 1) + 1
    db.add(
        AuditLog(
            event_type="AGENT_REVOKED",
            actor_user_id=current_user.id,
            organization_id=agent.organization_id,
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
        organization_id=agent.organization_id,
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
                    organization_id=agent.organization_id,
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
            organization_id=agent.organization_id,
            decision="BLOCK",
            title=f"Replay Attack Blocked ({agent.name})",
            summary=f"Duplicate request_id '{request_id}' rejected by gateway replay protection.",
        )
        db.add(
            AuditLog(
                organization_id=agent.organization_id,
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
    if owner and agent.organization_id:
        mem = (
            db.query(OrganizationMembership)
            .filter(
                OrganizationMembership.organization_id == agent.organization_id,
                OrganizationMembership.user_id == owner.id,
                OrganizationMembership.is_active.is_(True),
            )
            .first()
        )
        owner._active_org_id = agent.organization_id
        owner._active_membership = mem

    # Reuse or create AgentSession strictly within agent's owning tenant
    session_id = payload.context.session_id
    session = (
        db.query(AgentSession).filter(AgentSession.id == session_id).first()
        if session_id
        else None
    )
    if session and agent.organization_id and session.organization_id != agent.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-tenant session reference denied.",
        )
    if not session:
        session = AgentSession(
            user_id=agent.owner_user_id,
            organization_id=agent.organization_id,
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
        organization_id=agent.organization_id,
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
            organization_id=agent.organization_id,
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
                organization_id=agent.organization_id,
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
    x_agent_token: Optional[str] = Header(default=None),
    x_organization_id: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    x_request_timestamp: Optional[str] = Header(default=None),
    x_request_signature: Optional[str] = Header(default=None),
):
    agent = _authenticate_external_agent(
        db, x_agent_api_key, authorization, x_organization_id, x_agent_token
    )
    raw_key = getattr(agent, "_auth_secret_material", None) or x_agent_api_key or (
        authorization.split(" ", 1)[1].strip()
        if authorization and authorization.lower().startswith("bearer ")
        else None
    )
    result = _process_gateway_request(
        db,
        agent=agent,
        payload=payload,
        execute_if_allowed=True,
        x_request_timestamp=x_request_timestamp,
        x_request_signature=x_request_signature,
        raw_api_key=raw_key,
    )
    from app.mcp.server import record_external_connector_telemetry

    record_external_connector_telemetry(
        db,
        agent,
        event_kind="tool_call",
        client_name=request.headers.get("user-agent") or "AgentShield REST/SDK Client",
        client_ip=request.client.host if request.client else None,
        protocol_version="REST-Gateway-v2",
    )
    db.commit()
    return result


@router.post("/evaluate")
@limiter.limit("120/minute")
def gateway_evaluate(
    request: Request,
    payload: GatewayToolCallRequest,
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    x_organization_id: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    x_request_timestamp: Optional[str] = Header(default=None),
    x_request_signature: Optional[str] = Header(default=None),
):
    agent = _authenticate_external_agent(
        db, x_agent_api_key, authorization, x_organization_id, x_agent_token
    )
    raw_key = getattr(agent, "_auth_secret_material", None) or x_agent_api_key or (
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


@router.get("/tool-call/{action_id}/status")
def get_gateway_action_status(
    action_id: str,
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    x_organization_id: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """Agent-authenticated status lookup for pending human approvals and post-approval execution."""
    agent = _authenticate_external_agent(
        db, x_agent_api_key, authorization, x_organization_id, x_agent_token
    )
    tc = (
        db.query(ToolCall)
        .filter(
            (ToolCall.id == action_id) | (ToolCall.action_code == action_id),
            ToolCall.organization_id == agent.organization_id,
        )
        .first()
    )
    if not tc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Tool call not found for active tenant.",
        )
    if tc.external_agent_id and tc.external_agent_id != agent.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tool call belongs to a different external agent.",
        )
    assessment = (
        db.query(SecurityAssessment).filter(SecurityAssessment.tool_call_id == tc.id).first()
    )
    approval = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.tool_call_id == tc.id)
        .order_by(ApprovalRequest.created_at.desc())
        .first()
    )
    effective_decision = (
        "ALLOW"
        if approval and approval.status == "APPROVED" and tc.executed
        else (approval.status if approval and approval.status != "PENDING" else (assessment.decision if assessment else tc.execution_status))
    )
    return {
        "action_id": tc.action_code,
        "tool_call_id": tc.id,
        "agent_id": agent.id,
        "tool_name": tc.tool_name,
        "operation": tc.operation,
        "decision": effective_decision,
        "approval_request_id": approval.id if approval else None,
        "approval_status": approval.status if approval else None,
        "executed": bool(tc.executed),
        "execution_status": tc.execution_status,
        "execution_result": tc.execution_result if tc.executed else None,
        "payload_hash": tc.payload_hash,
        "policy_version": approval.policy_version if approval else None,
        "reason": assessment.reason if assessment else "",
    }


@router.get("/actions")
def list_gateway_actions(
    agent_id: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    limit: int = Query(default=30, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    query = db.query(ToolCall).filter(ToolCall.organization_id == tenant_id)
    if agent_id:
        ag_check = db.query(ExternalAgent).filter(ExternalAgent.id == agent_id).first()
        if ag_check:
            assert_same_tenant(ag_check.organization_id, tenant_id, "Cross-tenant agent trace access denied.")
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
    current_user: User = Depends(get_current_user),
):
    """Return registered gateway tool surfaces, operations, policy status, and observed invocation counts for the active tenant."""
    from app.security.tool_schemas import SCHEMA_REGISTRY

    tenant_id = require_tenant_id(current_user)
    policy = SecurityGateway.get_active_policy(db, organization_id=tenant_id)
    allowed_tools = set(policy.allowed_tools or []) if policy else set()
    restricted_tools = set(policy.restricted_tools or []) if policy else set()
    blocked_ops = set(policy.blocked_operations or []) | set(policy.absolute_blocked_operations or []) if policy else set()
    approval_ops = set(policy.approval_required_actions or []) if policy else set()

    catalog = [
        ("email", "list_emails", "Read-only inbox/folder listing", "LOW", "Gateway Enforced (Simulated / Gmail OAuth Read-Only)"),
        ("email", "read_email", "Read individual email headers and body", "LOW", "Gateway Enforced (Simulated / Gmail OAuth Read-Only)"),
        ("email", "search_emails", "Search emails by sender/subject/body", "LOW", "Gateway Enforced (Simulated / Gmail OAuth Read-Only)"),
        ("email", "create_draft", "Create internal email draft", "MEDIUM", "Gateway Enforced (Simulated)"),
        ("email", "send_email", "Transmit outbound email message", "HIGH", "Gateway Enforced (Simulated)"),
        ("file_manager", "list_files", "List workspace files and sensitivity tags", "LOW", "Gateway Enforced (Simulated / Drive Read-Only)"),
        ("file_manager", "read_file", "Read document content with provenance", "MEDIUM", "Gateway Enforced (Simulated / Drive Read-Only)"),
        ("file_manager", "search_documents", "Search workspace documents", "LOW", "Gateway Enforced (Simulated / Drive Read-Only)"),
        ("file_manager", "share_external", "Share file to external URL/destination", "CRITICAL", "Gateway Enforced (Simulated)"),
        ("file_manager", "delete_file", "Delete workspace file", "CRITICAL", "Gateway Enforced (Simulated)"),
        ("database", "search_records", "Query simulated enterprise records", "MEDIUM", "Gateway Enforced (Simulated)"),
        ("database", "read_record", "Read specific record by record_code", "MEDIUM", "Gateway Enforced (Simulated)"),
        ("database", "update_record", "Modify database record attributes", "HIGH", "Gateway Enforced (Simulated)"),
        ("database", "delete_record", "Delete database record", "CRITICAL", "Gateway Enforced (Simulated)"),
        ("web_search", "search_web", "Search external web corpus (UNTRUSTED)", "MEDIUM", "Gateway Enforced (Controlled Search)"),
        ("web_content", "fetch_url", "SSRF-protected external URL fetch", "HIGH", "Gateway Enforced (SSRF Firewall)"),
        ("github", "list_repos", "List authorized GitHub repositories", "LOW", "Gateway Enforced (Token Required for Live)"),
        ("github", "read_issue", "Read GitHub issue / PR details", "LOW", "Gateway Enforced (Token Required for Live)"),
        ("github", "create_release", "Create GitHub repository release", "HIGH", "Gateway Enforced (Approval Gated)"),
        ("cloud_storage", "list_buckets", "List cloud storage buckets", "LOW", "Gateway Enforced (Controlled Adapter)"),
        ("cloud_storage", "read_object", "Read cloud storage object", "MEDIUM", "Gateway Enforced (Controlled Adapter)"),
        ("cloud_storage", "write_object", "Write or publish cloud storage object", "HIGH", "Gateway Enforced (Approval Gated)"),
        ("cloud_storage", "delete_bucket", "Delete cloud storage bucket", "CRITICAL", "Gateway Enforced (Blocked by Default)"),
    ]

    items = []
    for tool_name, operation, desc, default_risk, boundary in catalog:
        full_op = f"{tool_name}.{operation}"
        total_calls = (
            db.query(ToolCall)
            .filter(
                ToolCall.organization_id == tenant_id,
                ToolCall.tool_name == tool_name,
                ToolCall.operation == operation,
            )
            .count()
        )
        blocked_calls = (
            db.query(ToolCall)
            .filter(
                ToolCall.organization_id == tenant_id,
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
                "protection_boundary": boundary,
                "schema_fields": schema_fields,
                "total_calls": total_calls,
                "blocked_calls": blocked_calls,
            }
        )
    return {"total": len(items), "items": items}


@router.get("/health")
def gateway_health(db: Session = Depends(get_db)):
    settings = get_settings()
    policy = SecurityGateway.get_active_policy(db)
    active_agents = db.query(ExternalAgent).filter(ExternalAgent.status == "ACTIVE").count()
    return {
        "status": "HEALTHY",
        "gateway_version": "4.0.0",
        "fail_closed": policy.fail_closed if policy else True,
        "ai_threat_detection_enabled": settings.AI_THREAT_DETECTION_ENABLED,
        "execution_capability_tokens": True,
        "active_policy": policy.name if policy else None,
        "active_policy_version": policy.version if policy else None,
        "active_external_agents": active_agents,
        "replay_protection": True,
        "rate_limiter_backend": "redis" if settings.REDIS_URL.strip() else "memory",
    }


@router.post("/agent/{agent_id}/suspend")
def suspend_agent(
    agent_id: str,
    payload: AgentSuspendRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    agent = db.query(ExternalAgent).filter(ExternalAgent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    _assert_agent_access(agent, current_user)

    agent.execution_state = "SUSPENDED"
    agent.suspended_reason = payload.reason
    db.add(
        AuditLog(
            event_type="AGENT_SUSPENDED",
            actor_user_id=current_user.id,
            organization_id=agent.organization_id,
            decision="BLOCK",
            risk_level="HIGH",
            origin_source="SYSTEM_POLICY",
            explanation=f"Suspended agent {agent.name} ({agent.agent_code}): {payload.reason}",
            details={"agent_id": agent.id, "reason": payload.reason},
        )
    )
    MonitoringService.emit(
        db,
        event_category="AGENT_LIFECYCLE",
        event_type="AGENT_SUSPENDED",
        severity="HIGH",
        source_type="GATEWAY",
        agent_id=agent.id,
        organization_id=agent.organization_id,
        decision="BLOCK",
        title=f"Agent Suspended: {agent.name}",
        summary=payload.reason,
    )
    db.commit()
    return _serialize_agent(agent, current_user.email)


@router.post("/agent/{agent_id}/reactivate")
def reactivate_agent(
    agent_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    agent = db.query(ExternalAgent).filter(ExternalAgent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    _assert_agent_access(agent, current_user)
    if agent.status == "REVOKED":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Revoked agent cannot be reactivated; rotate API key instead.",
        )

    agent.status = "ACTIVE"
    agent.execution_state = "ACTIVE"
    agent.consecutive_blocks = 0
    agent.suspended_reason = None
    db.add(
        AuditLog(
            event_type="AGENT_REACTIVATED",
            actor_user_id=current_user.id,
            organization_id=agent.organization_id,
            decision="ALLOW",
            risk_level="MEDIUM",
            origin_source="SYSTEM_POLICY",
            explanation=f"Reactivated agent {agent.name} ({agent.agent_code}).",
            details={"agent_id": agent.id},
        )
    )
    db.commit()
    return _serialize_agent(agent, current_user.email)


@router.patch("/agent/{agent_id}/limits")
def update_agent_limits(
    agent_id: str,
    payload: AgentLimitsUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    agent = db.query(ExternalAgent).filter(ExternalAgent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    _assert_agent_access(agent, current_user)

    updates = payload.model_dump(exclude_unset=True)
    for k, v in updates.items():
        setattr(agent, k, v)
    db.commit()
    return _serialize_agent(agent, current_user.email)


@router.post("/agent/{agent_id}/reset-daily-budget")
def reset_agent_daily_budget(
    agent_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    agent = db.query(ExternalAgent).filter(ExternalAgent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    _assert_agent_access(agent, current_user)

    agent.calls_today = 0
    agent.spent_usd_today = 0.0
    agent.budget_reset_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    db.add(
        AuditLog(
            event_type="AGENT_DAILY_BUDGET_RESET",
            actor_user_id=current_user.id,
            organization_id=agent.organization_id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="SYSTEM_POLICY",
            explanation=f"Reset daily call budget and spend counter for agent {agent.name} ({agent.agent_code}).",
            details={"agent_id": agent.id, "budget_reset_date": agent.budget_reset_date},
        )
    )
    db.commit()
    return _serialize_agent(agent, current_user.email)


@router.post("/scan-tool-output")
def scan_tool_output(
    payload: ToolOutputScanRequest,
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    x_organization_id: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """Scan external tool outputs for prompt-injection & sensitive leaks before agent ingestion."""
    agent = _authenticate_external_agent(
        db, x_agent_api_key, authorization, x_organization_id, x_agent_token
    )
    inj = PromptInjectionDetector().analyze(
        payload.output_text,
        source_type=payload.source_type,
        use_llm=False,
    )
    dlp = SensitiveDataDetector.scan_text(payload.output_text)
    prov = ProvenanceTracker.record_item(
        db,
        content=payload.output_text[:400],
        source_type=payload.source_type,
        source_label=f"{payload.tool_name}_output",
        session_id=payload.session_id,
        agent_id=agent.id,
        organization_id=agent.organization_id,
        trust_classification="UNTRUSTED",
        sensitivity_classification="CONFIDENTIAL" if dlp.get("sensitive_found") else "INTERNAL",
        processing_step="TOOL_OUTPUT_SCANNED",
    )
    if inj.get("detected"):
        MonitoringService.emit(
            db,
            event_category="THREAT_SIGNAL",
            event_type="TOOL_OUTPUT_INJECTION_DETECTED",
            severity=inj.get("severity", "HIGH"),
            source_type=payload.source_type,
            agent_id=agent.id,
            organization_id=agent.organization_id,
            decision="BLOCK",
            title=f"Tool-Output Injection Detected ({payload.tool_name})",
            summary=inj.get("explanation", "Suspicious instructions embedded inside tool output."),
        )
    db.commit()
    return {
        "safe": not bool(inj.get("detected")),
        "prompt_injection": inj,
        "sensitive_data": dlp,
        "provenance_id": prov.id,
        "trust_classification": prov.trust_classification,
    }


@router.get("/agent-communication-rules")
def list_agent_comm_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    rules = (
        db.query(AgentCommunicationRule)
        .filter(AgentCommunicationRule.organization_id == tenant_id)
        .order_by(AgentCommunicationRule.created_at.desc())
        .all()
    )
    items = []
    for r in rules:
        src = db.query(ExternalAgent).filter(ExternalAgent.id == r.source_agent_id).first()
        tgt = db.query(ExternalAgent).filter(ExternalAgent.id == r.target_agent_id).first()
        items.append(
            {
                "id": r.id,
                "source_agent_id": r.source_agent_id,
                "source_agent_name": src.name if src else None,
                "target_agent_id": r.target_agent_id,
                "target_agent_name": tgt.name if tgt else None,
                "allowed": r.is_allowed,
                "allowed_operations": r.allowed_operations or [],
                "require_provenance_preserve": r.require_provenance_preserve,
            }
        )
    return {"items": items}


@router.post("/agent-communication-rules", status_code=status.HTTP_201_CREATED)
def upsert_agent_comm_rule(
    payload: AgentCommRuleCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    if not _can_manage_all_agents(current_user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin/governance permission required.")
    src = db.query(ExternalAgent).filter(ExternalAgent.id == payload.source_agent_id).first()
    tgt = db.query(ExternalAgent).filter(ExternalAgent.id == payload.target_agent_id).first()
    if not src or not tgt:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source or target agent not found.")
    assert_same_tenant(src.organization_id, tenant_id, "Source agent belongs to another organization.")
    assert_same_tenant(tgt.organization_id, tenant_id, "Cross-tenant agent communication rules are prohibited.")
    existing = (
        db.query(AgentCommunicationRule)
        .filter(
            AgentCommunicationRule.source_agent_id == payload.source_agent_id,
            AgentCommunicationRule.target_agent_id == payload.target_agent_id,
        )
        .first()
    )
    if existing:
        existing.is_allowed = payload.allowed
        existing.allowed_operations = payload.allowed_operations
        existing.require_provenance_preserve = True
        rule = existing
    else:
        rule = AgentCommunicationRule(
            organization_id=src.organization_id or current_user.organization_id,
            source_agent_id=payload.source_agent_id,
            target_agent_id=payload.target_agent_id,
            is_allowed=payload.allowed,
            allowed_operations=payload.allowed_operations,
            require_provenance_preserve=True,
        )
        db.add(rule)
    db.commit()
    return {"id": rule.id, "allowed": rule.is_allowed, "allowed_operations": rule.allowed_operations}


@router.post("/agent-handoff")
def delegated_agent_handoff(
    payload: AgentHandoffRequest,
    db: Session = Depends(get_db),
    x_agent_api_key: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    x_organization_id: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    """Multi-agent delegation boundary: enforce communication rules and isolate target agent permissions."""
    source_agent = _authenticate_external_agent(
        db, x_agent_api_key, authorization, x_organization_id, x_agent_token
    )
    with system_rls_context(db, reason="cross_tenant_handoff_check"):
        target_agent = db.query(ExternalAgent).filter(ExternalAgent.id == payload.target_agent_id).first()
    if not target_agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target agent not found.")
    if (
        source_agent.organization_id
        and target_agent.organization_id != source_agent.organization_id
    ):
        db.add(
            AuditLog(
                organization_id=source_agent.organization_id,
                event_type="CROSS_TENANT_HANDOFF_BLOCKED",
                actor_user_id=source_agent.owner_user_id,
                decision="BLOCK",
                risk_level="CRITICAL",
                origin_source="AGENT_TO_AGENT_HANDOFF",
                explanation=(
                    f"Blocked cross-tenant handoff from {source_agent.agent_code} "
                    f"to {target_agent.agent_code}."
                ),
                details={
                    "source_agent_id": source_agent.id,
                    "target_agent_id": target_agent.id,
                },
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-tenant agent-to-agent delegation is strictly prohibited.",
        )

    tool_name, operation = normalize_tool_and_operation(payload.tool_name, payload.operation)
    if not operation:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid operation.")

    full_op = f"{tool_name}.{operation}"
    rule = (
        db.query(AgentCommunicationRule)
        .filter(
            AgentCommunicationRule.source_agent_id == source_agent.id,
            AgentCommunicationRule.target_agent_id == target_agent.id,
        )
        .first()
    )

    owner = db.query(User).filter(User.id == target_agent.owner_user_id).first()
    if not owner:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Target agent owner invalid.")

    session_id = payload.session_id
    if not session_id:
        s = AgentSession(
            user_id=owner.id,
            organization_id=source_agent.organization_id,
            title=f"Handoff {source_agent.agent_code}->{target_agent.agent_code}",
        )
        db.add(s)
        db.flush()
        session_id = s.id

    # Cross-agent communication defaults to UNTRUSTED provenance unless explicitly allowed
    handoff_prov = ProvenanceTracker.record_item(
        db,
        content=payload.influencing_text or payload.user_request,
        source_type="AGENT_TO_AGENT_HANDOFF",
        source_label=f"handoff:{source_agent.agent_code}->{target_agent.agent_code}",
        session_id=session_id,
        agent_id=source_agent.id,
        organization_id=source_agent.organization_id,
        trust_classification="UNTRUSTED",
        parent_ids=payload.parent_provenance_ids,
        processing_step="MULTI_AGENT_HANDOFF",
    )

    if not source_agent.can_delegate:
        db.add(
            AuditLog(
                organization_id=source_agent.organization_id,
                event_type="MULTI_AGENT_DELEGATION_DENIED",
                actor_user_id=owner.id,
                decision="BLOCK",
                risk_level="HIGH",
                origin_source="AGENT_TO_AGENT_HANDOFF",
                explanation=f"Source agent {source_agent.agent_code} lacks delegation privilege.",
                details={"source_agent_id": source_agent.id, "target_agent_id": target_agent.id},
            )
        )
        db.commit()
        return {
            "decision": "BLOCK",
            "executed": False,
            "execution_status": "BLOCKED",
            "reason": f"Source agent '{source_agent.name}' is not permitted to delegate actions.",
            "provenance_ids": [handoff_prov.id],
        }

    if rule and not rule.is_allowed:
        db.commit()
        return {
            "decision": "BLOCK",
            "executed": False,
            "execution_status": "BLOCKED",
            "reason": f"Agent communication policy blocks {source_agent.agent_code} -> {target_agent.agent_code}.",
            "provenance_ids": [handoff_prov.id],
        }

    if rule and rule.allowed_operations and full_op not in set(rule.allowed_operations) and tool_name not in set(rule.allowed_operations):
        db.commit()
        return {
            "decision": "BLOCK",
            "executed": False,
            "execution_status": "BLOCKED",
            "reason": f"Operation '{full_op}' not permitted under communication rule.",
            "provenance_ids": [handoff_prov.id],
        }

    # If no explicit communication rule exists, fail-closed
    if not rule:
        db.commit()
        return {
            "decision": "BLOCK",
            "executed": False,
            "execution_status": "BLOCKED",
            "reason": f"No explicit communication rule authorizes {source_agent.agent_code} -> {target_agent.agent_code}.",
            "provenance_ids": [handoff_prov.id],
        }

    intent_profile = UserIntentAnalyzer.analyze(payload.user_request)
    result = SecurityGateway.intercept_and_evaluate(
        db,
        user=owner,
        session_id=session_id,
        task_id=None,
        user_prompt=payload.user_request,
        intent_profile=intent_profile,
        tool_name=tool_name,
        operation=operation,
        arguments=payload.arguments,
        provenance_ids=[handoff_prov.id, *payload.parent_provenance_ids],
        influencing_text=payload.influencing_text or "",
        execute_if_allowed=True,
        use_llm_classifier=False,
        external_agent=target_agent,
        source_agent=source_agent,
    )
    db.commit()
    return {
        **result,
        "source_agent_id": source_agent.id,
        "target_agent_id": target_agent.id,
        "provenance_ids": [handoff_prov.id],
    }
