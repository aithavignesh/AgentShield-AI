"""Enterprise Human Approval Workflow Service: manager routing, multi-level, delegation, escalation, and HMAC-verified execution."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.approvals.notifications import NotificationDispatcher
from app.core.security import compute_payload_hash, redact_secrets
from app.models import (
    ApprovalDecision,
    ApprovalRequest,
    AuditLog,
    Department,
    ExternalAgent,
    OrganizationMembership,
    SecurityPolicy,
    ToolCall,
    User,
)
from app.monitoring.event_bus import MonitoringService
from app.tools.simulators import GatewayAuthorizationContext, ToolSimulatorRegistry


class ApprovalError(ValueError):
    """Raised when an approval action is invalid, unauthorized, expired, revoked, or tampered."""


class ApprovalTenantError(ApprovalError):
    """Raised when an actor attempts to inspect, modify, approve, or route an approval across tenant boundaries."""


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class ApprovalService:
    """Manages enterprise approvals: routing, self-approval denial, multi-level, delegation, escalation, and safe execution."""

    @staticmethod
    def _assert_same_tenant(req: ApprovalRequest, actor: User) -> None:
        """Fail closed whenever actor active organization differs from the approval's owning tenant."""
        actor_org = actor.active_organization_id
        if req.organization_id and actor_org != req.organization_id:
            raise ApprovalTenantError(
                "Cross-tenant approval access denied: request belongs to another organization."
            )
        if not req.organization_id and actor_org:
            # Legacy untagged request cannot be mutated from another tenant context unless explicitly matched
            return

    @staticmethod
    def _get_tenant_policy(db: Session, organization_id: Optional[str]) -> Optional[SecurityPolicy]:
        q = db.query(SecurityPolicy).filter(SecurityPolicy.is_active.is_(True))
        if organization_id:
            q = q.filter(SecurityPolicy.organization_id == organization_id)
        return q.order_by(SecurityPolicy.updated_at.desc()).first()

    @staticmethod
    def _can_act_as_approver(db: Session, *, req: ApprovalRequest, reviewer: User) -> bool:
        """Verify reviewer has authority over the target organization/department/assignment."""
        if not reviewer.is_active:
            return False
        if not reviewer.effective_permissions.get("can_approve_actions", False):
            return False
        reviewer_org = reviewer.active_organization_id
        if req.organization_id != reviewer_org:
            return False

        role_name = reviewer.active_role_name
        if role_name in {"admin", "organization_owner", "company_administrator", "security_administrator"}:
            return True
        if req.delegated_to_user_id and reviewer.id == req.delegated_to_user_id:
            return True
        if req.assigned_approver_id and reviewer.id == req.assigned_approver_id:
            return True
        if req.escalation_approver_id and reviewer.id == req.escalation_approver_id:
            return True
        if req.department_id:
            dept = (
                db.query(Department)
                .filter(
                    Department.id == req.department_id,
                    Department.organization_id == req.organization_id if req.organization_id else True,
                )
                .first()
            )
            if dept and dept.manager_user_id == reviewer.id:
                return True
        if req.assigned_approver_id is None and role_name in {"analyst", "authorized_approver", "department_manager"}:
            return True
        return False

    @classmethod
    def approve(
        cls,
        db: Session,
        *,
        approval_id: str,
        reviewer: User,
        comment: str = "",
    ) -> Dict[str, Any]:
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
        if not req:
            raise ApprovalError("Approval request not found.")
        cls._assert_same_tenant(req, reviewer)
        if req.status != "PENDING":
            raise ApprovalError(f"Approval request is already '{req.status}'.")

        tool_call = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
        if not tool_call:
            raise ApprovalError("Associated ToolCall record not found.")

        active_policy = cls._get_tenant_policy(db, req.organization_id)
        role_name = reviewer.active_role_name

        # 1. Self-approval protection
        if reviewer.id == req.requested_by_user_id:
            allow_self_policy = bool(getattr(active_policy, "allow_self_approval", False))
            exec_self_allowed = (
                reviewer.active_manager_id is None
                and role_name in {"admin", "org_owner", "organization_owner"}
                and float(req.amount_usd or 0.0)
                < float(getattr(active_policy, "approval_amount_threshold_usd", 500.0) or 500.0)
                and bool(reviewer.effective_permissions.get("can_manage_policies", False))
            )
            if not allow_self_policy and not exec_self_allowed:
                db.add(
                    AuditLog(
                        organization_id=req.organization_id,
                        event_type="SELF_APPROVAL_BLOCKED",
                        actor_user_id=reviewer.id,
                        session_id=tool_call.session_id,
                        tool_call_id=tool_call.id,
                        action_code=tool_call.action_code,
                        tool_name=tool_call.tool_name,
                        operation=tool_call.operation,
                        decision="BLOCK",
                        risk_level="HIGH",
                        origin_source="SYSTEM_POLICY",
                        explanation=f"Blocked self-approval attempt by requester '{reviewer.email}' on {tool_call.action_code}.",
                        details={"approval_id": req.id, "role": role_name},
                    )
                )
                db.commit()
                raise ApprovalError("Self-approval is prohibited by enterprise policy; assign an authorized manager or approver.")

        # 2. Approver permission & org/department authority verification
        if not cls._can_act_as_approver(db, req=req, reviewer=reviewer):
            db.add(
                AuditLog(
                    organization_id=req.organization_id,
                    event_type="UNAUTHORIZED_APPROVAL_ATTEMPT",
                    actor_user_id=reviewer.id,
                    session_id=tool_call.session_id,
                    tool_call_id=tool_call.id,
                    action_code=tool_call.action_code,
                    decision="BLOCK",
                    risk_level="HIGH",
                    origin_source="SYSTEM_POLICY",
                    explanation=f"User '{reviewer.email}' lacks authority to approve {tool_call.action_code}.",
                    details={"approval_id": req.id, "assigned_approver_id": req.assigned_approver_id},
                )
            )
            db.commit()
            raise ApprovalError("Unauthorized approver: you are not assigned to this department, escalation, or organization approval queue.")

        # 3. Expiry enforcement
        if req.expires_at and datetime.now(timezone.utc) > _ensure_utc(req.expires_at):
            req.status = "EXPIRED"
            tool_call.execution_status = "APPROVAL_EXPIRED"
            db.add(
                AuditLog(
                    organization_id=req.organization_id,
                    event_type="APPROVAL_EXPIRED",
                    actor_user_id=reviewer.id,
                    session_id=tool_call.session_id,
                    tool_call_id=req.tool_call_id,
                    action_code=tool_call.action_code,
                    decision="BLOCK",
                    risk_level="MEDIUM",
                    origin_source=tool_call.origin_source_type,
                    explanation="Approval request expired before human confirmation.",
                    details={"approval_id": req.id},
                )
            )
            db.commit()
            raise ApprovalError("Approval request has expired; a new request is required.")

        # 4. Prevent human approval from overriding absolute company prohibitions or revoked agent state
        full_op = f"{tool_call.tool_name}.{tool_call.operation}"
        abs_blocked = set(getattr(active_policy, "absolute_blocked_operations", None) or []) if active_policy else set()
        blocked_dests = (getattr(active_policy, "blocked_destinations", None) or []) if active_policy else []
        dest_str = str(req.destination or "").lower()
        if full_op in abs_blocked or (dest_str and any(b.lower() in dest_str for b in blocked_dests)):
            req.status = "INVALIDATED"
            tool_call.execution_status = "BLOCKED_ABSOLUTE_POLICY"
            db.add(
                AuditLog(
                    organization_id=req.organization_id,
                    event_type="APPROVAL_ABSOLUTE_POLICY_DENIED",
                    actor_user_id=reviewer.id,
                    session_id=tool_call.session_id,
                    tool_call_id=tool_call.id,
                    action_code=tool_call.action_code,
                    tool_name=tool_call.tool_name,
                    operation=tool_call.operation,
                    decision="BLOCK",
                    risk_level="CRITICAL",
                    origin_source="SYSTEM_POLICY",
                    explanation=f"Human approval cannot override absolute company prohibition on '{full_op}'.",
                    details={"approval_id": req.id},
                )
            )
            db.commit()
            raise ApprovalError(f"Operation '{full_op}' violates an absolute company-wide prohibition and cannot be approved.")

        if req.external_agent_id:
            agent = db.query(ExternalAgent).filter(ExternalAgent.id == req.external_agent_id).first()
            if agent and (agent.status != "ACTIVE" or getattr(agent, "execution_state", "ACTIVE") in {"REVOKED", "SUSPENDED"}):
                req.status = "INVALIDATED"
                tool_call.execution_status = "BLOCKED_AGENT_STATE"
                db.commit()
                raise ApprovalError(f"Agent '{agent.name}' is currently '{agent.status}/{agent.execution_state}'; cannot execute approved action.")

        # 5. Bind to exact payload, agent identity, and policy version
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
                    organization_id=req.organization_id,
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

        # 6. Prevent concurrent duplicate approvals via atomic row check + single-use execution guard
        if tool_call.executed:
            raise ApprovalError("Action has already been executed.")

        history = list(req.approval_history or [])
        # Multi-level progression check
        if int(req.current_level or 1) < int(req.required_levels or 1):
            for prev in history:
                if prev.get("event") == "LEVEL_APPROVED" and prev.get("reviewer_id") == reviewer.id:
                    raise ApprovalError("Same reviewer cannot sign multiple levels of a multi-level approval.")
            req.current_level = int(req.current_level or 1) + 1
            req.approval_level = req.current_level
            history.append(
                {
                    "event": "LEVEL_APPROVED",
                    "level": req.current_level - 1,
                    "reviewer_id": reviewer.id,
                    "reviewer_email": reviewer.email,
                    "comment": comment,
                    "at": datetime.now(timezone.utc).isoformat(),
                }
            )
            req.approval_history = history
            if req.escalation_approver_id:
                req.assigned_approver_id = req.escalation_approver_id
                esc_user = db.query(User).filter(User.id == req.escalation_approver_id).first()
                requester = db.query(User).filter(User.id == req.requested_by_user_id).first()
                NotificationDispatcher.dispatch_approval_request(
                    db,
                    req=req,
                    approver=esc_user,
                    requester=requester,
                    action_code=tool_call.action_code,
                    operation_label=full_op,
                    event_kind=f"LEVEL_{req.current_level}_APPROVAL_REQUIRED",
                )
            db.add(
                AuditLog(
                    organization_id=req.organization_id,
                    event_type="APPROVAL_LEVEL_ADVANCED",
                    actor_user_id=reviewer.id,
                    session_id=tool_call.session_id,
                    tool_call_id=tool_call.id,
                    action_code=tool_call.action_code,
                    tool_name=tool_call.tool_name,
                    operation=tool_call.operation,
                    decision="REQUIRE_APPROVAL",
                    risk_level=req.risk_level or "HIGH",
                    origin_source=tool_call.origin_source_type,
                    explanation=f"{reviewer.email} signed level {req.current_level - 1}/{req.required_levels}; awaiting next approver.",
                    details={"approval_id": req.id, "current_level": req.current_level},
                )
            )
            db.commit()
            return {
                "approval_id": req.id,
                "status": req.status,
                "current_level": req.current_level,
                "required_levels": req.required_levels,
                "action_code": tool_call.action_code,
                "executed": False,
                "execution_result": None,
            }

        # Final approval decision -> atomic transition before tool execution
        updated_rows = (
            db.query(ApprovalRequest)
            .filter(ApprovalRequest.id == req.id, ApprovalRequest.status == "PENDING")
            .update({"status": "APPROVED"}, synchronize_session=False)
        )
        if updated_rows != 1:
            db.rollback()
            raise ApprovalError("Concurrent approval detected; request was already resolved.")
        db.refresh(req)

        history.append(
            {
                "event": "APPROVED_FINAL",
                "level": req.current_level,
                "reviewer_id": reviewer.id,
                "reviewer_email": reviewer.email,
                "comment": comment,
                "at": datetime.now(timezone.utc).isoformat(),
            }
        )
        req.approval_history = history

        decision_row = ApprovalDecision(
            organization_id=req.organization_id,
            approval_request_id=req.id,
            decided_by_user_id=reviewer.id,
            decision="APPROVED",
            comment=comment,
            payload_hash_verified=recomputed_hash,
        )
        db.add(decision_row)
        db.flush()

        auth_ctx = GatewayAuthorizationContext.mint(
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

        if req.external_agent_id:
            agent = db.query(ExternalAgent).filter(ExternalAgent.id == req.external_agent_id).first()
            if agent and agent.status == "ACTIVE":
                agent.execution_state = "ACTIVE"
                agent.spent_usd_today = float(agent.spent_usd_today or 0.0) + float(req.amount_usd or 0.0)

        db.add(
            AuditLog(
                organization_id=req.organization_id,
                event_type="APPROVAL_GRANTED_AND_EXECUTED",
                actor_user_id=reviewer.id,
                session_id=tool_call.session_id,
                tool_call_id=tool_call.id,
                action_code=tool_call.action_code,
                tool_name=tool_call.tool_name,
                operation=tool_call.operation,
                decision="ALLOW",
                risk_level=req.risk_level or "MEDIUM",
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
            organization_id=req.organization_id,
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

    @classmethod
    def reject(
        cls,
        db: Session,
        *,
        approval_id: str,
        reviewer: User,
        comment: str = "",
    ) -> Dict[str, Any]:
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
        if not req:
            raise ApprovalError("Approval request not found.")
        cls._assert_same_tenant(req, reviewer)
        if req.status != "PENDING":
            raise ApprovalError(f"Approval request is already '{req.status}'.")
        if not cls._can_act_as_approver(db, req=req, reviewer=reviewer):
            raise ApprovalError("Unauthorized approver for this approval request.")

        tool_call = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
        if not tool_call:
            raise ApprovalError("Associated ToolCall record not found.")

        decision_row = ApprovalDecision(
            organization_id=req.organization_id,
            approval_request_id=req.id,
            decided_by_user_id=reviewer.id,
            decision="REJECTED",
            comment=comment,
            payload_hash_verified=req.payload_hash,
        )
        req.status = "REJECTED"
        history = list(req.approval_history or [])
        history.append(
            {
                "event": "REJECTED",
                "reviewer_id": reviewer.id,
                "reviewer_email": reviewer.email,
                "comment": comment,
                "at": datetime.now(timezone.utc).isoformat(),
            }
        )
        req.approval_history = history
        tool_call.executed = False
        tool_call.execution_status = "REJECTED"
        tool_call.execution_result = {
            "rejected": True,
            "reason": comment or "Rejected by human reviewer.",
        }
        if req.external_agent_id:
            agent = db.query(ExternalAgent).filter(ExternalAgent.id == req.external_agent_id).first()
            if agent and agent.status == "ACTIVE":
                agent.execution_state = "ACTIVE"
        db.add(decision_row)
        db.add(
            AuditLog(
                organization_id=req.organization_id,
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
            organization_id=req.organization_id,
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

    @classmethod
    def revoke(
        cls,
        db: Session,
        *,
        approval_id: str,
        reviewer: User,
        reason: str = "Revoked by administrator.",
    ) -> Dict[str, Any]:
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
        if not req:
            raise ApprovalError("Approval request not found.")
        cls._assert_same_tenant(req, reviewer)
        if req.status not in {"PENDING", "APPROVED"}:
            raise ApprovalError(f"Cannot revoke approval in state '{req.status}'.")

        tool_call = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
        req.status = "REVOKED"
        history = list(req.approval_history or [])
        history.append(
            {
                "event": "REVOKED",
                "reviewer_email": reviewer.email,
                "reason": reason,
                "at": datetime.now(timezone.utc).isoformat(),
            }
        )
        req.approval_history = history
        if tool_call and not tool_call.executed:
            tool_call.execution_status = "REVOKED"

        db.add(
            AuditLog(
                organization_id=req.organization_id,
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

    @classmethod
    def cancel(
        cls,
        db: Session,
        *,
        approval_id: str,
        actor: User,
        reason: str = "Cancelled by requester or manager.",
    ) -> Dict[str, Any]:
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
        if not req:
            raise ApprovalError("Approval request not found.")
        cls._assert_same_tenant(req, actor)
        if req.status != "PENDING":
            raise ApprovalError(f"Cannot cancel approval in state '{req.status}'.")
        if actor.id != req.requested_by_user_id and not actor.effective_permissions.get("can_approve_actions", False):
            raise ApprovalError("Only the requester or an authorized approver can cancel a pending request.")

        req.status = "CANCELLED"
        req.cancelled_by_user_id = actor.id
        tool_call = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
        if tool_call and not tool_call.executed:
            tool_call.execution_status = "CANCELLED"
        history = list(req.approval_history or [])
        history.append(
            {
                "event": "CANCELLED",
                "actor_email": actor.email,
                "reason": reason,
                "at": datetime.now(timezone.utc).isoformat(),
            }
        )
        req.approval_history = history
        db.add(
            AuditLog(
                organization_id=req.organization_id,
                event_type="APPROVAL_CANCELLED",
                actor_user_id=actor.id,
                tool_call_id=req.tool_call_id,
                action_code=tool_call.action_code if tool_call else None,
                decision="BLOCK",
                risk_level="LOW",
                origin_source="USER_INPUT",
                explanation=redact_secrets(f"Approval cancelled by {actor.email}: {reason}"),
                details={"approval_id": req.id},
            )
        )
        db.commit()
        return {"approval_id": req.id, "status": "CANCELLED"}

    @classmethod
    def delegate(
        cls,
        db: Session,
        *,
        approval_id: str,
        actor: User,
        delegate_user_id: str,
        comment: str = "",
    ) -> Dict[str, Any]:
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
        if not req:
            raise ApprovalError("Approval request not found.")
        cls._assert_same_tenant(req, actor)
        if req.status != "PENDING":
            raise ApprovalError("Only PENDING approval requests can be delegated.")
        if not cls._can_act_as_approver(db, req=req, reviewer=actor):
            raise ApprovalError("Not authorized to delegate this approval.")

        delegate = db.query(User).filter(User.id == delegate_user_id, User.is_active.is_(True)).first()
        if not delegate:
            raise ApprovalError("Target delegate user not found or inactive.")
        if req.organization_id:
            del_mem = (
                db.query(OrganizationMembership)
                .filter(
                    OrganizationMembership.organization_id == req.organization_id,
                    OrganizationMembership.user_id == delegate.id,
                    OrganizationMembership.is_active.is_(True),
                )
                .first()
            )
            if not del_mem and delegate.organization_id != req.organization_id:
                raise ApprovalTenantError("Cannot delegate approval to a user outside this organization.")
            if del_mem is not None:
                delegate._active_org_id = req.organization_id
                delegate._active_membership = del_mem
        if delegate.id == req.requested_by_user_id:
            raise ApprovalError("Cannot delegate an approval back to the original requester.")
        if not delegate.effective_permissions.get("can_approve_actions", False):
            raise ApprovalError("Target delegate user lacks 'can_approve_actions' permission.")

        req.delegated_to_user_id = delegate.id
        req.assigned_approver_id = delegate.id
        history = list(req.approval_history or [])
        history.append(
            {
                "event": "DELEGATED",
                "from_email": actor.email,
                "to_email": delegate.email,
                "comment": comment,
                "at": datetime.now(timezone.utc).isoformat(),
            }
        )
        req.approval_history = history
        tool_call = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
        requester = db.query(User).filter(User.id == req.requested_by_user_id).first()
        NotificationDispatcher.dispatch_approval_request(
            db,
            req=req,
            approver=delegate,
            requester=requester,
            action_code=tool_call.action_code if tool_call else req.id[:8],
            operation_label=f"{tool_call.tool_name}.{tool_call.operation}" if tool_call else "gateway_action",
            event_kind="APPROVAL_DELEGATED",
        )
        db.add(
            AuditLog(
                organization_id=req.organization_id,
                event_type="APPROVAL_DELEGATED",
                actor_user_id=actor.id,
                tool_call_id=req.tool_call_id,
                action_code=tool_call.action_code if tool_call else None,
                decision="REQUIRE_APPROVAL",
                risk_level="LOW",
                origin_source="SYSTEM_POLICY",
                explanation=f"{actor.email} delegated approval {req.id} to {delegate.email}. {comment}".strip(),
                details={"delegate_user_id": delegate.id},
            )
        )
        db.commit()
        return {"approval_id": req.id, "delegated_to": delegate.email, "status": req.status}

    @classmethod
    def escalate(
        cls,
        db: Session,
        *,
        approval_id: str,
        actor: User,
        reason: str = "Escalated due to SLA / risk.",
    ) -> Dict[str, Any]:
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
        if not req:
            raise ApprovalError("Approval request not found.")
        cls._assert_same_tenant(req, actor)
        if req.status != "PENDING":
            raise ApprovalError("Only PENDING requests can be escalated.")

        target_id = req.escalation_approver_id
        target_user: Optional[User] = (
            db.query(User).filter(User.id == target_id, User.is_active.is_(True)).first()
            if target_id
            else None
        )
        if not target_user:
            if req.organization_id:
                mem_uids = [
                    r[0]
                    for r in db.query(OrganizationMembership.user_id)
                    .filter(
                        OrganizationMembership.organization_id == req.organization_id,
                        OrganizationMembership.is_active.is_(True),
                    )
                    .all()
                ]
                admins = (
                    db.query(User)
                    .filter(
                        User.is_active.is_(True),
                        (User.organization_id == req.organization_id)
                        | (User.id.in_(mem_uids) if mem_uids else False),
                    )
                    .all()
                )
            else:
                admins = db.query(User).filter(User.is_active.is_(True)).all()
            for u in admins:
                if (
                    u.id != req.requested_by_user_id
                    and u.id != req.assigned_approver_id
                    and u.effective_permissions.get("can_manage_policies", False)
                ):
                    target_user = u
                    break
        if not target_user:
            raise ApprovalError("No alternate escalation approver available in organization.")

        req.assigned_approver_id = target_user.id
        req.escalated_at = datetime.now(timezone.utc)
        history = list(req.approval_history or [])
        history.append(
            {
                "event": "ESCALATED",
                "by_email": actor.email,
                "to_email": target_user.email,
                "reason": reason,
                "at": datetime.now(timezone.utc).isoformat(),
            }
        )
        req.approval_history = history
        tool_call = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
        requester = db.query(User).filter(User.id == req.requested_by_user_id).first()
        NotificationDispatcher.dispatch_approval_request(
            db,
            req=req,
            approver=target_user,
            requester=requester,
            action_code=tool_call.action_code if tool_call else req.id[:8],
            operation_label=f"{tool_call.tool_name}.{tool_call.operation}" if tool_call else "gateway_action",
            event_kind="APPROVAL_ESCALATED",
        )
        db.commit()
        return {"approval_id": req.id, "escalated_to": target_user.email, "status": req.status}

    @staticmethod
    def process_reminders(db: Session, *, actor: User, older_than_minutes: int = 0) -> Dict[str, Any]:
        """Send reminder notifications for aging pending approvals in actor's tenant."""
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=max(0, older_than_minutes))
        q = db.query(ApprovalRequest).filter(
            ApprovalRequest.status == "PENDING", ApprovalRequest.created_at <= cutoff
        )
        if actor.active_organization_id:
            q = q.filter(ApprovalRequest.organization_id == actor.active_organization_id)
        pending = q.all()
        reminded = []
        for req in pending:
            target = (
                db.query(User).filter(User.id == req.assigned_approver_id).first()
                if req.assigned_approver_id
                else None
            )
            if not target:
                continue
            tool_call = db.query(ToolCall).filter(ToolCall.id == req.tool_call_id).first()
            requester = db.query(User).filter(User.id == req.requested_by_user_id).first()
            req.reminder_count = int(req.reminder_count or 0) + 1
            req.last_reminder_at = datetime.now(timezone.utc)
            NotificationDispatcher.dispatch_approval_request(
                db,
                req=req,
                approver=target,
                requester=requester,
                action_code=tool_call.action_code if tool_call else req.id[:8],
                operation_label=f"{tool_call.tool_name}.{tool_call.operation}" if tool_call else "gateway_action",
                event_kind="APPROVAL_REMINDER",
            )
            reminded.append(req.id)
        db.commit()
        return {"reminded_count": len(reminded), "approval_ids": reminded, "triggered_by": actor.email}
