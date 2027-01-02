"""Security Gateway evaluation, decisions listing, and dashboard summary REST endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import assert_same_tenant, get_current_user, require_tenant_id
from app.database.session import get_db
from app.models import (
    AgentSession,
    ApprovalRequest,
    AuditLog,
    ExternalAgent,
    SecurityAssessment,
    SecurityEvent,
    ToolCall,
    User,
)
from app.provenance.tracker import ProvenanceTracker
from app.schemas.all import SecurityEvaluateRequest
from app.security.gateway import SecurityGateway
from app.security.intent_analyzer import UserIntentAnalyzer

router = APIRouter(prefix="/api/security", tags=["Security Gateway"])


@router.post("/evaluate")
def evaluate_action(
    payload: SecurityEvaluateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    session_id = payload.session_id
    if session_id:
        existing_sess = db.query(AgentSession).filter(AgentSession.id == session_id).first()
        if existing_sess:
            assert_same_tenant(existing_sess.organization_id, tenant_id, "Cross-tenant session reference denied.")
    else:
        session = AgentSession(
            user_id=current_user.id,
            organization_id=tenant_id,
            title=f"Direct Eval: {payload.tool_name}.{payload.operation}",
            status="EVALUATION",
        )
        db.add(session)
        db.flush()
        session_id = session.id

    prov = ProvenanceTracker.record_item(
        db,
        content=payload.influencing_text or payload.user_prompt,
        source_type=payload.source_type,
        source_label=f"Evaluate:{payload.source_type}",
        session_id=session_id,
        organization_id=tenant_id,
    )
    intent_profile = UserIntentAnalyzer.analyze(payload.user_prompt)

    result = SecurityGateway.intercept_and_evaluate(
        db,
        user=current_user,
        session_id=session_id,
        task_id=None,
        user_prompt=payload.user_prompt,
        intent_profile=intent_profile,
        tool_name=payload.tool_name,
        operation=payload.operation,
        arguments=payload.arguments,
        provenance_ids=[prov.id],
        influencing_text=payload.influencing_text,
        execute_if_allowed=payload.execute_if_allowed,
    )
    db.commit()
    return result


@router.get("/decisions")
def list_security_decisions(
    decision: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    query = db.query(SecurityAssessment).filter(SecurityAssessment.organization_id == tenant_id)
    if decision:
        query = query.filter(SecurityAssessment.decision == decision)

    total = query.count()
    items = (
        query.order_by(SecurityAssessment.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "items": [
            {
                "id": a.id,
                "tool_call_id": a.tool_call_id,
                "action_code": a.action_code,
                "action_name": a.action_name,
                "origin_source": a.origin_source,
                "intent_match": a.intent_match,
                "sensitive_data_detected": a.sensitive_data_detected,
                "destination_authorized": a.destination_authorized,
                "prompt_injection_detected": a.prompt_injection_detected,
                "risk_score": a.risk_score,
                "risk_level": a.risk_level,
                "decision": a.decision,
                "reason": a.reason,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in items
        ],
    }


@router.get("/summary")
def get_security_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    base_assess = db.query(SecurityAssessment).filter(SecurityAssessment.organization_id == tenant_id)
    total_actions = base_assess.count()
    allowed_count = base_assess.filter(SecurityAssessment.decision == "ALLOW").count()
    blocked_count = base_assess.filter(SecurityAssessment.decision == "BLOCK").count()
    approval_required_count = base_assess.filter(SecurityAssessment.decision == "REQUIRE_APPROVAL").count()
    pending_approvals = (
        db.query(ApprovalRequest)
        .filter(
            ApprovalRequest.organization_id == tenant_id,
            ApprovalRequest.status == "PENDING",
        )
        .count()
    )
    injection_detections = base_assess.filter(SecurityAssessment.prompt_injection_detected.is_(True)).count()
    avg_latency = (
        db.query(func.avg(ToolCall.latency_ms))
        .filter(ToolCall.organization_id == tenant_id)
        .scalar()
        or 0.0
    )

    # Breakdown by tool and decision for charts
    all_assessments = (
        base_assess
        .order_by(SecurityAssessment.created_at.desc())
        .limit(200)
        .all()
    )
    by_tool = {}
    by_risk = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for a in all_assessments:
        tool = a.action_name.split(".")[0] if "." in a.action_name else a.action_name
        if tool not in by_tool:
            by_tool[tool] = {"tool": tool, "ALLOW": 0, "BLOCK": 0, "REQUIRE_APPROVAL": 0}
        if a.decision in by_tool[tool]:
            by_tool[tool][a.decision] += 1
        if a.risk_level in by_risk:
            by_risk[a.risk_level] += 1

    recent_events = (
        db.query(AuditLog)
        .filter(AuditLog.organization_id == tenant_id)
        .order_by(AuditLog.created_at.desc())
        .limit(10)
        .all()
    )
    registered_agents = (
        db.query(ExternalAgent).filter(ExternalAgent.organization_id == tenant_id).count()
    )
    active_agents = (
        db.query(ExternalAgent)
        .filter(ExternalAgent.organization_id == tenant_id, ExternalAgent.status == "ACTIVE")
        .count()
    )
    active_sessions = (
        db.query(AgentSession).filter(AgentSession.organization_id == tenant_id).count()
    )
    recent_threats = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.organization_id == tenant_id,
            SecurityEvent.severity.in_(["HIGH", "CRITICAL"]),
        )
        .count()
    )

    return {
        "total_actions": total_actions,
        "allowed_actions": allowed_count,
        "blocked_actions": blocked_count,
        "approval_required_actions": approval_required_count,
        "pending_approvals": pending_approvals,
        "prompt_injection_detections": injection_detections,
        "registered_agents": registered_agents,
        "active_agents": active_agents,
        "active_sessions": active_sessions,
        "recent_threats": recent_threats,
        "avg_gateway_latency_ms": round(float(avg_latency), 2),
        "tool_breakdown": list(by_tool.values()),
        "risk_breakdown": [
            {"level": k, "count": v} for k, v in by_risk.items()
        ],
        "recent_events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "action_code": e.action_code,
                "tool_name": e.tool_name,
                "operation": e.operation,
                "decision": e.decision,
                "risk_level": e.risk_level,
                "origin_source": e.origin_source,
                "explanation": e.explanation,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in recent_events
        ],
    }
