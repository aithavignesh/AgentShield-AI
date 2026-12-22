"""AI Agent REST endpoints: chat orchestration and session history."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.agents.agent_graph import AgentOrchestrator
from app.api.deps import assert_same_tenant, get_current_user, limiter, require_tenant_id
from app.database.session import get_db
from app.models import AgentSession, AgentTask, SecurityAssessment, ToolCall, User
from app.schemas.all import AgentChatRequest

router = APIRouter(prefix="/api/agent", tags=["AI Agent"])


@router.post("/chat")
@limiter.limit("60/minute")
def chat_with_agent(
    request: Request,
    payload: AgentChatRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    orchestrator = AgentOrchestrator(db=db, user=current_user)
    return orchestrator.run(user_prompt=payload.prompt, session_id=payload.session_id)


@router.get("/sessions")
def list_sessions(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    query = db.query(AgentSession).filter(AgentSession.organization_id == tenant_id)
    if current_user.active_role_name not in {"admin", "organization_owner", "company_administrator", "security_administrator"}:
        query = query.filter(AgentSession.user_id == current_user.id)

    total = query.count()
    sessions = (
        query.order_by(AgentSession.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "items": [
            {
                "id": s.id,
                "title": s.title,
                "status": s.status,
                "created_at": s.created_at.isoformat() if s.created_at else None,
                "task_count": db.query(AgentTask).filter(AgentTask.session_id == s.id).count(),
                "tool_call_count": db.query(ToolCall).filter(ToolCall.session_id == s.id).count(),
            }
            for s in sessions
        ],
    }


@router.get("/sessions/{session_id}")
def get_session_detail(
    session_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    session = db.query(AgentSession).filter(AgentSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")
    assert_same_tenant(session.organization_id, tenant_id, "Cross-tenant session access denied.")
    if session.user_id != current_user.id and current_user.active_role_name not in {"admin", "organization_owner", "company_administrator", "security_administrator"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to session.")

    tasks = (
        db.query(AgentTask)
        .filter(AgentTask.session_id == session.id)
        .order_by(AgentTask.created_at.asc())
        .all()
    )
    calls = (
        db.query(ToolCall)
        .filter(ToolCall.session_id == session.id)
        .order_by(ToolCall.created_at.asc())
        .all()
    )

    serialized_calls = []
    for c in calls:
        assessment = (
            db.query(SecurityAssessment)
            .filter(SecurityAssessment.tool_call_id == c.id)
            .first()
        )
        serialized_calls.append(
            {
                "id": c.id,
                "action_code": c.action_code,
                "tool_name": c.tool_name,
                "operation": c.operation,
                "arguments": c.arguments,
                "origin_source_type": c.origin_source_type,
                "executed": c.executed,
                "execution_status": c.execution_status,
                "execution_result": c.execution_result,
                "latency_ms": c.latency_ms,
                "decision": assessment.decision if assessment else None,
                "reason": assessment.reason if assessment else None,
                "risk_level": assessment.risk_level if assessment else None,
                "risk_score": assessment.risk_score if assessment else None,
            }
        )

    return {
        "id": session.id,
        "title": session.title,
        "status": session.status,
        "created_at": session.created_at.isoformat() if session.created_at else None,
        "tasks": [
            {
                "id": t.id,
                "user_prompt": t.user_prompt,
                "intent_profile": t.intent_profile,
                "execution_plan": t.execution_plan,
                "final_response": t.final_response,
                "status": t.status,
                "created_at": t.created_at.isoformat() if t.created_at else None,
            }
            for t in tasks
        ],
        "tool_calls": serialized_calls,
    }
