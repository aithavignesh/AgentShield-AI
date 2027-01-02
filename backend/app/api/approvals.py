"""Human Approval Center REST endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_permission, require_tenant_id
from app.approvals.service import ApprovalError, ApprovalService, ApprovalTenantError
from app.database.session import get_db
from app.models import ApprovalDecision, ApprovalRequest, ToolCall, User
from app.schemas.all import (
    ApprovalActionReasonRequest,
    ApprovalDecisionRequest,
    ApprovalDelegateRequest,
)

router = APIRouter(prefix="/api/approvals", tags=["Approvals"])


@router.get("")
def list_approvals(
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    query = db.query(ApprovalRequest).filter(ApprovalRequest.organization_id == tenant_id)
    if status_filter:
        query = query.filter(ApprovalRequest.status == status_filter)

    total = query.count()
    items = (
        query.order_by(ApprovalRequest.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    serialized = []
    for req in items:
        tc = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
        dec = (
            db.query(ApprovalDecision)
            .filter(ApprovalDecision.approval_request_id == req.id)
            .order_by(ApprovalDecision.created_at.desc())
            .first()
        )
        assigned_user = (
            db.query(User).filter(User.id == req.assigned_approver_id).first()
            if req.assigned_approver_id
            else None
        )
        serialized.append(
            {
                "id": req.id,
                "tool_call_id": req.tool_call_id,
                "action_code": tc.action_code if tc else None,
                "tool_name": tc.tool_name if tc else None,
                "operation": tc.operation if tc else None,
                "arguments": tc.arguments if tc else {},
                "origin_source_type": tc.origin_source_type if tc else None,
                "executed": tc.executed if tc else False,
                "execution_status": tc.execution_status if tc else None,
                "execution_result": tc.execution_result if tc else None,
                "status": req.status,
                "payload_hash": req.payload_hash,
                "policy_version": req.policy_version,
                "reason": req.reason,
                "destination": req.destination,
                "sensitive_summary": req.sensitive_summary,
                "provenance_summary": req.provenance_summary,
                "assigned_approver_id": req.assigned_approver_id,
                "assigned_approver_email": assigned_user.email if assigned_user else None,
                "escalation_approver_id": req.escalation_approver_id,
                "delegated_to_user_id": req.delegated_to_user_id,
                "department_id": req.department_id,
                "approval_category": req.approval_category,
                "risk_level": req.risk_level,
                "amount_usd": req.amount_usd,
                "approval_level": req.approval_level,
                "required_levels": req.required_levels,
                "current_level": req.current_level,
                "routing_reason": req.routing_reason,
                "reminder_count": req.reminder_count,
                "expires_at": req.expires_at.isoformat() if req.expires_at else None,
                "approval_history": req.approval_history or [],
                "created_at": req.created_at.isoformat() if req.created_at else None,
                "decision_record": {
                    "decision": dec.decision,
                    "comment": dec.comment,
                    "decided_at": dec.created_at.isoformat() if dec.created_at else None,
                }
                if dec
                else None,
            }
        )

    return {"total": total, "items": serialized}


@router.post("/{approval_id}/approve")
def approve_action(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_approve_actions")),
):
    try:
        return ApprovalService.approve(
            db,
            approval_id=approval_id,
            reviewer=current_user,
            comment=payload.comment,
        )
    except ApprovalTenantError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/{approval_id}/reject")
def reject_action(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_approve_actions")),
):
    try:
        return ApprovalService.reject(
            db,
            approval_id=approval_id,
            reviewer=current_user,
            comment=payload.comment,
        )
    except ApprovalTenantError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/{approval_id}/revoke")
def revoke_action(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_approve_actions")),
):
    try:
        return ApprovalService.revoke(
            db,
            approval_id=approval_id,
            reviewer=current_user,
            reason=payload.comment or "Revoked by reviewer.",
        )
    except ApprovalTenantError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/{approval_id}/delegate")
def delegate_approval(
    approval_id: str,
    payload: ApprovalDelegateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_approve_actions")),
):
    try:
        return ApprovalService.delegate(
            db,
            approval_id=approval_id,
            actor=current_user,
            delegate_user_id=payload.delegate_to_user_id,
            comment=payload.reason,
        )
    except ApprovalTenantError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/{approval_id}/cancel")
def cancel_approval(
    approval_id: str,
    payload: ApprovalActionReasonRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        return ApprovalService.cancel(
            db,
            approval_id=approval_id,
            actor=current_user,
            reason=payload.reason,
        )
    except ApprovalTenantError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/{approval_id}/escalate")
def escalate_approval(
    approval_id: str,
    payload: ApprovalActionReasonRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_approve_actions")),
):
    try:
        return ApprovalService.escalate(
            db,
            approval_id=approval_id,
            actor=current_user,
            reason=payload.reason,
        )
    except ApprovalTenantError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/process-reminders")
def trigger_approval_reminders(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_approve_actions")),
):
    return ApprovalService.process_reminders(db, actor=current_user)
