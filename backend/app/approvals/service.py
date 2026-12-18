"""Human Approval Workflow Service with payload-hash, agent identity, policy-version, expiry, and revocation."""

from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy.orm import Session

from app.core.security import compute_payload_hash, redact_secrets
from app.models import ApprovalDecision, ApprovalRequest, AuditLog, SecurityPolicy, ToolCall, User
from app.monitoring.event_bus import MonitoringService
from app.tools.simulators import GatewayAuthorizationContext, ToolSimulatorRegistry


class ApprovalError(ValueError):
    """Raised when an approval action is invalid, expired, revoked, or tampered."""


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class ApprovalService:
    """Manages approval decisions, expiry, revocation, and post-approval execution."""

    @staticmethod
    def approve(
        db: Session,
        *,
        approval_id: str,
        reviewer: User,
        comment: str = "",
    ) -> Dict[str, Any]:
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
        if not req:
            raise ApprovalError("Approval request not found.")
        if req.status != "PENDING":
            raise ApprovalError(f"Approval request is already '{req.status}'.")

        if req.expires_at and datetime.now(timezone.utc) > _ensure_utc(req.expires_at):
            req.status = "EXPIRED"
            tool_call = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
            if tool_call:
                tool_call.execution_status = "APPROVAL_EXPIRED"
            db.add(
                AuditLog(
                    event_type="APPROVAL_EXPIRED",
                    actor_user_id=reviewer.id,
                    session_id=tool_call.session_id if tool_call else None,
                    tool_call_id=req.tool_call_id,
                    action_code=tool_call.action_code if tool_call else None,
                    decision="BLOCK",
                    risk_level="MEDIUM",
                    origin_source=tool_call.origin_source_type if tool_call else "SYSTEM_POLICY",
                    explanation="Approval request expired before human confirmation.",
                    details={"approval_id": req.id},
                )
            )
            db.commit()
            raise ApprovalError("Approval request has expired; a new request is required.")

        tool_call = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
        if not tool_call:
            raise ApprovalError("Associated ToolCall record not found.")

        active_policy = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.is_active.is_(True))
            .order_by(SecurityPolicy.updated_at.desc())
            .first()
        )
        current_policy_version = active_policy.version if active_policy else req.policy_version

        recomputed_hash = compute_payload_hash(
            tool_call.tool_name,
            tool_call.operation,
            tool_call.arguments,
            current_policy_version,
            agent_id=req.external_agent_id,
        )
        if recomputed_hash != req.payload_hash or current_policy_version != req.policy_version:
            req.status = "INVALIDATED"
            tool_call.execution_status = "APPROVAL_INVALIDATED"
            db.add(
                AuditLog(
                    event_type="APPROVAL_INVALIDATED",
                    actor_user_id=reviewer.id,
                    session_id=tool_call.session_id,
                    tool_call_id=tool_call.id,
                    action_code=tool_call.action_code,
                    tool_name=tool_call.tool_name,
                    operation=tool_call.operation,
                    decision="BLOCK",
                    risk_level="HIGH",
                    origin_source=tool_call.origin_source_type,
                    explanation=(
                        "Approval invalidated because action payload, agent identity, or security "
                        "policy version changed after the approval request was created."
                    ),
                    details={
                        "expected_hash": req.payload_hash,
                        "recomputed_hash": recomputed_hash,
                        "expected_policy_version": req.policy_version,
                        "current_policy_version": current_policy_version,
                    },
                )
            )
            MonitoringService.emit(
                db,
                event_category="THREAT_ALERT",
                event_type="APPROVAL_PAYLOAD_TAMPER_DETECTED",
                severity="HIGH",
                source_type="GATEWAY",
                agent_id=req.external_agent_id,
                action_code=tool_call.action_code,
                decision="BLOCK",
                title=f"Approval Invalidated for {tool_call.action_code}",
                summary="Payload or policy mismatch detected during human approval verification.",
            )
            db.commit()
            raise ApprovalError(
                "Payload, agent identity, or security policy changed since request creation; new approval required."
            )

        decision_row = ApprovalDecision(
            approval_request_id=req.id,
            decided_by_user_id=reviewer.id,
            decision="APPROVED",
            comment=comment,
            payload_hash_verified=recomputed_hash,
        )
        req.status = "APPROVED"
        db.add(decision_row)

        auth_ctx = GatewayAuthorizationContext(
            tool_call_id=tool_call.id,
            action_code=tool_call.action_code,
            decision="APPROVED",
            payload_hash=recomputed_hash,
        )
        exec_result = ToolSimulatorRegistry.execute(
            db,
            auth_ctx,
            tool_call.tool_name,
            tool_call.operation,
            tool_call.arguments,
        )
        tool_call.executed = True
        tool_call.execution_status = "EXECUTED"
        tool_call.execution_result = exec_result

        db.add(
            AuditLog(
                event_type="APPROVAL_GRANTED_AND_EXECUTED",
                actor_user_id=reviewer.id,
                session_id=tool_call.session_id,
                tool_call_id=tool_call.id,
                action_code=tool_call.action_code,
                tool_name=tool_call.tool_name,
                operation=tool_call.operation,
                decision="ALLOW",
                risk_level="MEDIUM",
                origin_source=tool_call.origin_source_type,
                explanation=redact_secrets(
                    f"Human reviewer {reviewer.email} approved {tool_call.action_code} "
                    f"({tool_call.tool_name}.{tool_call.operation}). {comment}".strip()
                ),
                details={
                    "approval_id": req.id,
                    "payload_hash": recomputed_hash,
                    "execution_result": exec_result,
                },
            )
        )
        MonitoringService.emit(
            db,
            event_category="RUNTIME_ACTION_PROTECTION",
            event_type="APPROVAL_EXECUTED",
            severity="INFO",
            source_type="GATEWAY",
            agent_id=req.external_agent_id,
            action_code=tool_call.action_code,
            decision="ALLOW",
            title=f"Approved & Executed {tool_call.tool_name}.{tool_call.operation}",
            summary=f"Human reviewer {reviewer.email} authorized {tool_call.action_code}.",
        )
        db.commit()
        return {
            "approval_id": req.id,
            "status": req.status,
            "action_code": tool_call.action_code,
            "executed": tool_call.executed,
            "execution_result": exec_result,
        }

    @staticmethod
    def reject(
        db: Session,
        *,
        approval_id: str,
        reviewer: User,
        comment: str = "",
    ) -> Dict[str, Any]:
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
        if not req:
            raise ApprovalError("Approval request not found.")
        if req.status != "PENDING":
            raise ApprovalError(f"Approval request is already '{req.status}'.")

        tool_call = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
        if not tool_call:
            raise ApprovalError("Associated ToolCall record not found.")

        decision_row = ApprovalDecision(
            approval_request_id=req.id,
            decided_by_user_id=reviewer.id,
            decision="REJECTED",
            comment=comment,
            payload_hash_verified=req.payload_hash,
        )
        req.status = "REJECTED"
        tool_call.executed = False
        tool_call.execution_status = "REJECTED"
        tool_call.execution_result = {
            "rejected": True,
            "reason": comment or "Rejected by human reviewer.",
        }
        db.add(decision_row)
        db.add(
            AuditLog(
                event_type="APPROVAL_REJECTED",
                actor_user_id=reviewer.id,
                session_id=tool_call.session_id,
                tool_call_id=tool_call.id,
                action_code=tool_call.action_code,
                tool_name=tool_call.tool_name,
                operation=tool_call.operation,
                decision="BLOCK",
                risk_level="MEDIUM",
                origin_source=tool_call.origin_source_type,
                explanation=redact_secrets(
                    f"Human reviewer {reviewer.email} rejected {tool_call.action_code}. {comment}".strip()
                ),
                details={"approval_id": req.id},
            )
        )
        MonitoringService.emit(
            db,
            event_category="RUNTIME_ACTION_PROTECTION",
            event_type="APPROVAL_REJECTED",
            severity="MEDIUM",
            source_type="GATEWAY",
            agent_id=req.external_agent_id,
            action_code=tool_call.action_code,
            decision="BLOCK",
            title=f"Rejected {tool_call.tool_name}.{tool_call.operation}",
            summary=f"Human reviewer {reviewer.email} rejected {tool_call.action_code}.",
        )
        db.commit()
        return {
            "approval_id": req.id,
            "status": req.status,
            "action_code": tool_call.action_code,
            "executed": False,
        }

    @staticmethod
    def revoke(
        db: Session,
        *,
        approval_id: str,
        reviewer: User,
        reason: str = "Revoked by administrator.",
    ) -> Dict[str, Any]:
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
        if not req:
            raise ApprovalError("Approval request not found.")
        if req.status not in {"PENDING", "APPROVED"}:
            raise ApprovalError(f"Cannot revoke approval in state '{req.status}'.")

        tool_call = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
        req.status = "REVOKED"
        if tool_call and not tool_call.executed:
            tool_call.execution_status = "REVOKED"

        db.add(
            AuditLog(
                event_type="APPROVAL_REVOKED",
                actor_user_id=reviewer.id,
                session_id=tool_call.session_id if tool_call else None,
                tool_call_id=req.tool_call_id,
                action_code=tool_call.action_code if tool_call else None,
                decision="BLOCK",
                risk_level="HIGH",
                origin_source="SYSTEM_POLICY",
                explanation=redact_secrets(f"Approval {req.id} revoked by {reviewer.email}: {reason}"),
                details={"approval_id": req.id},
            )
        )
        db.commit()
        return {"approval_id": req.id, "status": "REVOKED"}
