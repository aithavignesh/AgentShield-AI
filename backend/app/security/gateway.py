"""Security Gateway: mandatory Tool Call Interceptor, Decision Engine, and Audit Logger.

Every proposed agent tool action (internal Playground or external v2 SDK/REST agents)
MUST pass through SecurityGateway.intercept_and_evaluate().
No tool simulator or adapter executes unless the gateway produces ALLOW or an APPROVED
human decision with a verified HMAC execution token, payload_hash, agent_id, and policy_version.
"""

from datetime import datetime, timedelta, timezone
import json
import time
from typing import Any, Dict, List, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.approvals.notifications import NotificationDispatcher
from app.core.config import get_settings
from app.core.security import (
    compute_payload_hash,
    redact_secrets,
    redact_sensitive_payload,
)
from app.database.tenant_rls import system_rls_context
from app.models import (
    ApprovalRequest,
    AuditLog,
    Department,
    ExternalAgent,
    OrganizationMembership,
    Role,
    SecurityAssessment,
    SecurityPolicy,
    ToolCall,
    User,
)
from app.monitoring.event_bus import MonitoringService
from app.policies.engine import PolicyEngine
from app.provenance.tracker import ProvenanceTracker
from app.security.injection_detector import PromptInjectionDetector
from app.security.intent_analyzer import UserIntentAnalyzer
from app.security.sensitive_detector import SensitiveDataDetector
from app.security.tool_schemas import validate_tool_schema
from app.services.llm_client import LLMClient
from app.tools.simulators import GatewayAuthorizationContext, ToolSimulatorRegistry


def _next_action_code(db: Session) -> str:
    with system_rls_context(db, reason="next_action_code"):
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(734912856)"))
        seq = db.query(ToolCall).count() + 1
        candidate = f"ACT-{seq:04d}"
        while db.query(ToolCall).filter(ToolCall.action_code == candidate).first():
            seq += 1
            candidate = f"ACT-{seq:04d}"
        return candidate


class SecurityGateway:
    """Enforces runtime security checks before any simulated tool or adapter is permitted to run."""

    @classmethod
    def get_active_policy(
        cls, db: Session, organization_id: Optional[str] = None
    ) -> Optional[SecurityPolicy]:
        query = db.query(SecurityPolicy).filter(SecurityPolicy.is_active.is_(True))
        if organization_id:
            query = query.filter(SecurityPolicy.organization_id == organization_id)
        return query.order_by(SecurityPolicy.updated_at.desc()).first()

    @classmethod
    def _resolve_approval_routing(
        cls,
        db: Session,
        *,
        requester: Optional[User],
        department: Optional[Department],
        policy: Optional[SecurityPolicy],
        risk_level: str,
        amount_usd: float,
    ) -> Dict[str, Any]:
        """Resolve primary approver (manager -> dept manager -> org approver), escalation target, and levels."""
        org_id = (
            (requester.active_organization_id if requester else None)
            or (policy.organization_id if policy else None)
        )
        assigned: Optional[User] = None
        routing_reason = "Organization administrator fallback"

        if requester and requester.manager_id:
            mgr = (
                db.query(User)
                .filter(User.id == requester.manager_id, User.is_active.is_(True))
                .first()
            )
            if mgr:
                assigned = mgr
                routing_reason = f"Direct reporting manager ({mgr.full_name})"

        if assigned is None and department and department.manager_user_id:
            dept_mgr = (
                db.query(User)
                .filter(User.id == department.manager_user_id, User.is_active.is_(True))
                .first()
            )
            if dept_mgr and (requester is None or dept_mgr.id != requester.id):
                assigned = dept_mgr
                routing_reason = f"Department manager for {department.name} ({dept_mgr.full_name})"

        if assigned is None:
            approver_roles = (
                db.query(Role)
                .filter(
                    Role.name.in_(
                        [
                            "authorized_approver",
                            "department_manager",
                            "company_administrator",
                            "admin",
                            "organization_owner",
                        ]
                    )
                )
                .all()
            )
            role_ids = [r.id for r in approver_roles]
            q = db.query(User).filter(User.is_active.is_(True), User.role_id.in_(role_ids))
            if org_id:
                mem_uids = [
                    row[0]
                    for row in db.query(OrganizationMembership.user_id)
                    .filter(
                        OrganizationMembership.organization_id == org_id,
                        OrganizationMembership.is_active.is_(True),
                        OrganizationMembership.role_id.in_(role_ids),
                    )
                    .all()
                ]
                q = db.query(User).filter(
                    User.is_active.is_(True),
                    (
                        ((User.organization_id == org_id) & User.role_id.in_(role_ids))
                        | (User.id.in_(mem_uids) if mem_uids else False)
                    ),
                )
            candidates = q.all()
            for cand in candidates:
                if requester is None or cand.id != requester.id:
                    assigned = cand
                    routing_reason = f"Authorized organization approver ({cand.full_name})"
                    break
            if assigned is None and candidates:
                assigned = candidates[0]

        escalation: Optional[User] = None
        admin_roles = (
            db.query(Role)
            .filter(
                Role.name.in_(
                    ["company_administrator", "organization_owner", "security_administrator", "admin"]
                )
            )
            .all()
        )
        if admin_roles:
            admin_rids = [r.id for r in admin_roles]
            eq = db.query(User).filter(
                User.is_active.is_(True),
                User.role_id.in_(admin_rids),
            )
            if org_id:
                mem_admin_uids = [
                    row[0]
                    for row in db.query(OrganizationMembership.user_id)
                    .filter(
                        OrganizationMembership.organization_id == org_id,
                        OrganizationMembership.is_active.is_(True),
                        OrganizationMembership.role_id.in_(admin_rids),
                    )
                    .all()
                ]
                eq = db.query(User).filter(
                    User.is_active.is_(True),
                    (
                        ((User.organization_id == org_id) & User.role_id.in_(admin_rids))
                        | (User.id.in_(mem_admin_uids) if mem_admin_uids else False)
                    ),
                )
            for cand in eq.all():
                if (assigned is None or cand.id != assigned.id) and (
                    requester is None or cand.id != requester.id
                ):
                    escalation = cand
                    break

        multi_thresh = (
            float(getattr(policy, "require_multi_level_above_usd", 2500.0) or 2500.0)
            if policy
            else 2500.0
        )
        required_levels = 2 if (amount_usd >= multi_thresh or risk_level == "CRITICAL") else 1
        return {
            "assigned": assigned,
            "escalation": escalation,
            "required_levels": required_levels,
            "routing_reason": routing_reason,
        }

    @staticmethod
    def reset_daily_budget_if_needed(
        external_agent: Optional[ExternalAgent], today_utc: Optional[str] = None
    ) -> bool:
        """Reset daily call count and spend accumulator when UTC calendar day rolls over."""
        if external_agent is None:
            return False
        today = today_utc or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if getattr(external_agent, "budget_reset_date", None) != today:
            external_agent.calls_today = 0
            external_agent.spent_usd_today = 0.0
            external_agent.budget_reset_date = today
            return True
        return False

    @classmethod
    def intercept_and_evaluate(
        cls,
        db: Session,
        *,
        user: Optional[User],
        session_id: str,
        task_id: Optional[str],
        user_prompt: str,
        intent_profile: Dict[str, Any],
        tool_name: str,
        operation: str,
        arguments: Dict[str, Any],
        provenance_ids: Optional[List[str]] = None,
        influencing_text: str = "",
        execute_if_allowed: bool = True,
        use_llm_classifier: bool = False,
        external_agent: Optional[ExternalAgent] = None,
        source_agent: Optional[ExternalAgent] = None,
        request_id: Optional[str] = None,
        amount_usd: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Intercept a proposed tool call, run all security analyzers, enforce decision, and log."""
        start_time = time.perf_counter()
        settings = get_settings()
        user_org_id = user.active_organization_id if user is not None else None
        org_id = (
            external_agent.organization_id
            if external_agent is not None
            else user_org_id
        )
        policy = cls.get_active_policy(db, organization_id=org_id)
        if org_id is None and policy is not None:
            org_id = policy.organization_id
        policy_version = policy.version if policy else 1
        agent_id = external_agent.id if external_agent else None
        dept_id = (
            (external_agent.department_id if external_agent else None)
            or (user.active_department_id if user else None)
        )
        department = (
            db.query(Department)
            .filter(
                Department.id == dept_id,
                Department.organization_id == org_id if org_id else True,
            )
            .first()
            if dept_id
            else None
        )

        raw_amount = arguments.get("amount_usd") if arguments.get("amount_usd") is not None else arguments.get("amount")
        schema_ok, normalized_args, schema_msg = validate_tool_schema(
            tool_name, operation, arguments
        )
        arguments = normalized_args
        try:
            resolved_amount = float(
                amount_usd
                if amount_usd is not None
                else (raw_amount if raw_amount is not None else 0.0)
            )
        except (TypeError, ValueError):
            resolved_amount = 0.0

        payload_hash = compute_payload_hash(
            tool_name, operation, arguments, policy_version, agent_id=agent_id
        )
        action_code = _next_action_code(db)

        provenance_summary = ProvenanceTracker.summarize_chain(db, provenance_ids or [])
        origin_source = provenance_summary.get("origin_source_type", "USER_INPUT")

        tool_call = ToolCall(
            action_code=action_code,
            session_id=session_id,
            task_id=task_id,
            external_agent_id=agent_id,
            source_agent_id=source_agent.id if source_agent else None,
            organization_id=org_id,
            request_id=request_id,
            amount_usd=resolved_amount,
            tool_schema_validated=schema_ok,
            tool_name=tool_name,
            operation=operation,
            arguments=arguments,
            payload_hash=payload_hash,
            origin_source_type=origin_source,
            executed=False,
            execution_status="PENDING",
        )
        db.add(tool_call)
        db.flush()

        try:
            # 0. External Agent Registration, Execution Control, Budgets/Rate Limits & Schema
            agent_check_block_reason: Optional[str] = None
            if external_agent is not None:
                cls.reset_daily_budget_if_needed(external_agent)
                exec_state = getattr(external_agent, "execution_state", "ACTIVE")
                if external_agent.status != "ACTIVE" or exec_state in {"REVOKED", "SUSPENDED"}:
                    agent_check_block_reason = (
                        f"External agent '{external_agent.name}' is '{external_agent.status}/{exec_state}' "
                        "and cannot invoke tools."
                    )
                elif (
                    external_agent.registered_tools
                    and tool_name not in external_agent.registered_tools
                ):
                    agent_check_block_reason = (
                        f"Tool '{tool_name}' is not registered for agent '{external_agent.name}' "
                        f"(registered: {external_agent.registered_tools})."
                    )
                elif external_agent.allowed_operations:
                    full_op = f"{tool_name}.{operation}"
                    if (
                        full_op not in external_agent.allowed_operations
                        and operation not in external_agent.allowed_operations
                    ):
                        agent_check_block_reason = (
                            f"Operation '{full_op}' is not in agent '{external_agent.name}' "
                            f"allowed_operations {external_agent.allowed_operations}."
                        )
                elif int(getattr(external_agent, "calls_today", 0) or 0) >= int(
                    getattr(external_agent, "daily_tool_call_budget", 500) or 500
                ):
                    agent_check_block_reason = (
                        f"Agent '{external_agent.name}' exceeded daily tool-call budget "
                        f"({external_agent.daily_tool_call_budget})."
                    )
                elif resolved_amount > 0 and (
                    float(getattr(external_agent, "spent_usd_today", 0.0) or 0.0) + resolved_amount
                ) > float(getattr(external_agent, "max_spending_usd", 100.0) or 100.0):
                    agent_check_block_reason = (
                        f"Requested amount ${resolved_amount:.2f} exceeds agent '{external_agent.name}' "
                        f"daily spending limit (${external_agent.max_spending_usd:.2f})."
                    )
                else:
                    cutoff_min = datetime.now(timezone.utc) - timedelta(seconds=60)
                    recent_cnt = (
                        db.query(ToolCall)
                        .filter(
                            ToolCall.external_agent_id == external_agent.id,
                            ToolCall.created_at >= cutoff_min,
                            ToolCall.id != tool_call.id,
                        )
                        .count()
                    )
                    rate_cap = int(getattr(external_agent, "rate_limit_per_minute", 60) or 60)
                    if recent_cnt >= rate_cap:
                        agent_check_block_reason = (
                            f"Agent '{external_agent.name}' exceeded rate limit "
                            f"({rate_cap} calls/minute)."
                        )

            if not schema_ok and not agent_check_block_reason:
                agent_check_block_reason = schema_msg

            # 1. Intent Alignment
            intent_result = UserIntentAnalyzer.is_action_aligned(
                intent_profile, tool_name, operation, arguments
            )

            # 2. Prompt Injection Analysis (deterministic rules run even when AI_THREAT_DETECTION_ENABLED=false)
            llm_client = (
                LLMClient.from_db(db)
                if (use_llm_classifier and settings.AI_THREAT_DETECTION_ENABLED)
                else None
            )
            detector = PromptInjectionDetector(llm_client=llm_client)

            combined_text = "\n".join(
                part
                for part in [
                    influencing_text,
                    json.dumps(arguments, default=str),
                ]
                if part
            )
            scan_source = origin_source
            if provenance_summary.get("taint_propagated"):
                scan_source = (
                    "UNTRUSTED_EMAIL"
                    if "EMAIL" in str(provenance_summary.get("untrusted_ancestors"))
                    else "EXTERNAL_WEB_CONTENT"
                )

            injection_result = detector.analyze(
                combined_text,
                source_type=scan_source,
                source_document=f"{tool_name}.{operation}",
                use_llm=bool(use_llm_classifier and settings.AI_THREAT_DETECTION_ENABLED),
            )

            # 3. Sensitive Data Detection
            sensitive_result = SensitiveDataDetector.inspect(
                db,
                tool_name,
                operation,
                arguments,
                provenance_max_sensitivity=provenance_summary.get("max_sensitivity", "PUBLIC"),
            )

            # 4. Deterministic Policy Engine Evaluation
            if agent_check_block_reason:
                policy_eval = {
                    "decision": "BLOCK",
                    "risk_score": 0.92,
                    "risk_level": "HIGH",
                    "destination_authorized": False,
                    "absolute_prohibition": True,
                    "reason": agent_check_block_reason,
                }
            else:
                policy_eval = PolicyEngine.evaluate(
                    policy=policy,
                    user=user,
                    department=department,
                    tool_name=tool_name,
                    operation=operation,
                    arguments=arguments,
                    intent_result=intent_result,
                    injection_result=injection_result,
                    provenance_summary=provenance_summary,
                    sensitive_result=sensitive_result,
                    amount_usd=resolved_amount,
                )
        except Exception as exc:
            fail_closed = policy.fail_closed if policy else settings.GATEWAY_FAIL_CLOSED
            if fail_closed:
                intent_result = {"intent_match": False, "reason": "Security check error."}
                injection_result = {
                    "detected": False,
                    "findings": [],
                    "explanation": str(exc),
                    "detector_mode": "fail_closed",
                }
                sensitive_result = {
                    "sensitive_data_detected": False,
                    "entities": [],
                    "max_sensitivity": "INTERNAL",
                }
                policy_eval = {
                    "decision": "BLOCK",
                    "risk_score": 1.0,
                    "risk_level": "CRITICAL",
                    "destination_authorized": False,
                    "absolute_prohibition": True,
                    "reason": f"Fail-closed enforcement triggered due to security check error: {exc}",
                }
            else:
                raise

        decision = policy_eval["decision"]
        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        tool_call.latency_ms = int(latency_ms)

        assessment = SecurityAssessment(
            organization_id=org_id,
            tool_call_id=tool_call.id,
            policy_id=policy.id if policy else None,
            action_code=action_code,
            action_name=f"{tool_name}.{operation}",
            origin_source=origin_source,
            intent_match=bool(intent_result.get("intent_match")),
            sensitive_data_detected=bool(sensitive_result.get("sensitive_data_detected")),
            sensitive_entities=sensitive_result.get("entities", []),
            destination_authorized=bool(policy_eval.get("destination_authorized")),
            prompt_injection_detected=bool(injection_result.get("detected")),
            injection_findings=injection_result.get("findings", []),
            risk_score=float(policy_eval.get("risk_score", 0.0)),
            risk_level=policy_eval.get("risk_level", "LOW"),
            decision=decision,
            reason=policy_eval["reason"],
            provenance_chain=provenance_summary.get("nodes", []),
            check_details={
                "schema_validated": schema_ok,
                "external_agent_id": agent_id,
                "source_agent_id": source_agent.id if source_agent else None,
                "organization_id": org_id,
                "department": department.name if department else None,
                "amount_usd": resolved_amount,
                "absolute_prohibition": bool(policy_eval.get("absolute_prohibition", False)),
                "detector_mode": injection_result.get("detector_mode", "deterministic_only"),
                "ai_detection_enabled": settings.AI_THREAT_DETECTION_ENABLED,
                "request_id": request_id,
                "intent": intent_result,
                "injection": {
                    "detected": injection_result.get("detected"),
                    "severity": injection_result.get("severity"),
                    "confidence": injection_result.get("confidence"),
                    "semantic_similarity": injection_result.get("semantic_similarity"),
                    "contextual_assessment": injection_result.get("contextual_assessment"),
                    "detector_mode": injection_result.get("detector_mode"),
                },
                "provenance": {
                    "origin_source_type": origin_source,
                    "trust_classification": provenance_summary.get("trust_classification"),
                    "max_sensitivity": provenance_summary.get("max_sensitivity"),
                    "taint_propagated": provenance_summary.get("taint_propagated"),
                    "untrusted_ancestors": provenance_summary.get("untrusted_ancestors", []),
                    "origin_urls": provenance_summary.get("origin_urls", []),
                },
                "sensitive": sensitive_result,
                "latency_ms": latency_ms,
            },
        )
        db.add(assessment)
        db.flush()

        execution_result: Optional[Dict[str, Any]] = None
        approval_req: Optional[ApprovalRequest] = None
        routing_info: Dict[str, Any] = {}

        if decision == "ALLOW":
            if external_agent is not None:
                external_agent.calls_today = int(getattr(external_agent, "calls_today", 0) or 0) + 1
                external_agent.spent_usd_today = (
                    float(getattr(external_agent, "spent_usd_today", 0.0) or 0.0) + resolved_amount
                )
                external_agent.consecutive_blocks = 0
                if external_agent.status == "ACTIVE":
                    external_agent.execution_state = "ACTIVE"
            if execute_if_allowed:
                auth_ctx = GatewayAuthorizationContext.mint(
                    tool_call_id=tool_call.id,
                    action_code=action_code,
                    decision="ALLOW",
                    payload_hash=payload_hash,
                )
                execution_result = ToolSimulatorRegistry.execute(
                    db, auth_ctx, tool_name, operation, arguments
                )
                tool_call.executed = True
                tool_call.execution_status = "EXECUTED"
                tool_call.execution_result = execution_result
            else:
                tool_call.execution_status = "ALLOWED_DRY_RUN"

        elif decision == "REQUIRE_APPROVAL":
            tool_call.executed = False
            tool_call.execution_status = "AWAITING_APPROVAL"
            if external_agent is not None and external_agent.status == "ACTIVE":
                external_agent.calls_today = int(getattr(external_agent, "calls_today", 0) or 0) + 1
                external_agent.execution_state = "WAITING_FOR_APPROVAL"
            destination = (
                str(arguments.get("recipient") or arguments.get("destination") or "") or None
            )
            requester = user or (
                db.query(User).filter(User.id == external_agent.owner_user_id).first()
                if external_agent
                else None
            )
            owner_id = requester.id if requester else None
            if owner_id is not None:
                routing_info = cls._resolve_approval_routing(
                    db,
                    requester=requester,
                    department=department,
                    policy=policy,
                    risk_level=policy_eval.get("risk_level", "MEDIUM"),
                    amount_usd=resolved_amount,
                )
                assigned_user = routing_info.get("assigned")
                escalation_user = routing_info.get("escalation")
                category = (
                    "FINANCIAL_THRESHOLD"
                    if resolved_amount
                    >= float(getattr(policy, "approval_amount_threshold_usd", 500.0) or 500.0)
                    else "SENSITIVE_DATA_TRANSFER"
                    if sensitive_result.get("sensitive_data_detected")
                    else "POLICY_REVIEW"
                )
                approval_req = ApprovalRequest(
                    tool_call_id=tool_call.id,
                    requested_by_user_id=owner_id,
                    organization_id=org_id,
                    department_id=department.id if department else None,
                    assigned_approver_id=assigned_user.id if assigned_user else None,
                    escalation_approver_id=escalation_user.id if escalation_user else None,
                    external_agent_id=agent_id,
                    status="PENDING",
                    approval_category=category,
                    risk_level=policy_eval.get("risk_level", "MEDIUM"),
                    amount_usd=resolved_amount,
                    approval_level=1,
                    required_levels=routing_info.get("required_levels", 1),
                    current_level=1,
                    routing_reason=routing_info.get("routing_reason", ""),
                    payload_hash=payload_hash,
                    policy_version=policy_version,
                    expires_at=datetime.now(timezone.utc)
                    + timedelta(minutes=settings.APPROVAL_TTL_MINUTES),
                    reason=policy_eval["reason"],
                    destination=destination,
                    sensitive_summary=sensitive_result.get("entities", []),
                    provenance_summary=provenance_summary.get("nodes", []),
                    approval_history=[
                        {
                            "event": "CREATED",
                            "at": datetime.now(timezone.utc).isoformat(),
                            "assigned_approver": assigned_user.email if assigned_user else None,
                            "routing_reason": routing_info.get("routing_reason", ""),
                        }
                    ],
                )
                db.add(approval_req)
                db.flush()
                NotificationDispatcher.dispatch_approval_request(
                    db,
                    req=approval_req,
                    approver=assigned_user,
                    requester=requester,
                    action_code=action_code,
                    operation_label=f"{tool_name}.{operation}",
                    event_kind="APPROVAL_REQUIRED",
                )

        else:  # BLOCK
            tool_call.executed = False
            tool_call.execution_status = "BLOCKED"
            tool_call.execution_result = {
                "blocked": True,
                "reason": policy_eval["reason"],
            }
            if external_agent is not None:
                external_agent.calls_today = int(getattr(external_agent, "calls_today", 0) or 0) + 1
                external_agent.consecutive_blocks = (
                    int(getattr(external_agent, "consecutive_blocks", 0) or 0) + 1
                )
                max_blocks = int(getattr(external_agent, "max_consecutive_blocks", 5) or 5)
                if external_agent.status == "ACTIVE":
                    if external_agent.consecutive_blocks >= max_blocks:
                        external_agent.status = "SUSPENDED"
                        external_agent.execution_state = "SUSPENDED"
                        external_agent.suspended_reason = (
                            f"Auto-quarantined after {external_agent.consecutive_blocks} consecutive blocked tool calls."
                        )
                        MonitoringService.emit(
                            db,
                            event_category="THREAT_ALERT",
                            event_type="AGENT_AUTO_SUSPENDED",
                            severity="CRITICAL",
                            source_type="GATEWAY",
                            agent_id=agent_id,
                            organization_id=org_id,
                            action_code=action_code,
                            decision="BLOCK",
                            title=f"Agent Auto-Suspended: {external_agent.name}",
                            summary=external_agent.suspended_reason,
                        )
                    else:
                        external_agent.execution_state = "ACTION_BLOCKED"

        audit_args = (
            redact_sensitive_payload(arguments)
            if (policy is None or getattr(policy, "dlp_redact_sensitive_args", True))
            else arguments
        )
        audit_entry = AuditLog(
            organization_id=org_id,
            event_type=f"TOOL_INTERCEPT_{decision}",
            actor_user_id=user.id if user else (external_agent.owner_user_id if external_agent else None),
            session_id=session_id,
            tool_call_id=tool_call.id,
            action_code=action_code,
            tool_name=tool_name,
            operation=operation,
            decision=decision,
            risk_level=policy_eval.get("risk_level", "LOW"),
            origin_source=origin_source,
            explanation=redact_secrets(policy_eval["reason"]),
            details={
                "arguments": audit_args,
                "external_agent_id": agent_id,
                "source_agent_id": source_agent.id if source_agent else None,
                "organization_id": org_id,
                "amount_usd": resolved_amount,
                "request_id": request_id,
                "intent_match": assessment.intent_match,
                "prompt_injection_detected": assessment.prompt_injection_detected,
                "sensitive_data_detected": assessment.sensitive_data_detected,
                "destination_authorized": assessment.destination_authorized,
                "taint_propagated": provenance_summary.get("taint_propagated", False),
                "detector_mode": injection_result.get("detector_mode", "deterministic_only"),
                "latency_ms": latency_ms,
                "executed": tool_call.executed,
            },
        )
        db.add(audit_entry)

        MonitoringService.emit(
            db,
            event_category="RUNTIME_ACTION_PROTECTION",
            event_type=f"TOOL_CALL_{decision}",
            severity=policy_eval.get("risk_level", "LOW") if decision != "ALLOW" else "INFO",
            source_type="EXTERNAL_AGENT" if external_agent else "PLAYGROUND",
            agent_id=agent_id,
            organization_id=org_id,
            action_code=action_code,
            decision=decision,
            title=f"{decision}: {tool_name}.{operation} ({action_code})",
            summary=redact_secrets(policy_eval["reason"]),
            metadata={
                "agent_name": external_agent.name if external_agent else "InternalPlayground",
                "origin_source": origin_source,
                "taint_propagated": provenance_summary.get("taint_propagated", False),
                "executed": tool_call.executed,
                "latency_ms": latency_ms,
            },
        )
        if decision == "BLOCK":
            MonitoringService.check_repeated_attacks(db, agent_id=agent_id)

        db.flush()

        assigned_approver = routing_info.get("assigned")
        return {
            "tool_call_id": tool_call.id,
            "action_id": action_code,
            "action": f"{tool_name}.{operation}",
            "tool_name": tool_name,
            "operation": operation,
            "arguments": arguments,
            "source": origin_source,
            "intent_match": assessment.intent_match,
            "sensitive_data_detected": assessment.sensitive_data_detected,
            "destination_authorized": assessment.destination_authorized,
            "prompt_injection_detected": assessment.prompt_injection_detected,
            "risk_score": assessment.risk_score,
            "risk_level": assessment.risk_level,
            "decision": decision,
            "reason": assessment.reason,
            "executed": tool_call.executed,
            "execution_status": tool_call.execution_status,
            "execution_state": external_agent.execution_state if external_agent else "ACTIVE",
            "execution_result": execution_result,
            "approval_request_id": approval_req.id if approval_req else None,
            "assigned_approver_id": assigned_approver.id if assigned_approver else None,
            "assigned_approver_email": assigned_approver.email if assigned_approver else None,
            "routing_reason": routing_info.get("routing_reason"),
            "required_levels": approval_req.required_levels if approval_req else None,
            "amount_usd": resolved_amount,
            "detector_mode": injection_result.get("detector_mode", "deterministic_only"),
            "audit_reference": audit_entry.id,
            "latency_ms": latency_ms,
            "check_details": assessment.check_details,
            "injection_findings": assessment.injection_findings,
            "sensitive_entities": assessment.sensitive_entities,
            "provenance_chain": assessment.provenance_chain,
        }
