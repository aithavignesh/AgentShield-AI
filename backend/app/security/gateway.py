"""Security Gateway: mandatory Tool Call Interceptor, Decision Engine, and Audit Logger.

Every proposed agent tool action (internal Playground or external v2 SDK/REST agents)
MUST pass through SecurityGateway.intercept_and_evaluate().
No tool simulator or adapter executes unless the gateway produces ALLOW or an APPROVED
human decision with a verified matching payload_hash, agent_id, and policy_version.
"""

from datetime import datetime, timedelta, timezone
import json
import time
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import compute_payload_hash, redact_secrets
from app.models import (
    ApprovalRequest,
    AuditLog,
    ExternalAgent,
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
    count = db.query(ToolCall).count()
    return f"ACT-{count + 1:04d}"


class SecurityGateway:
    """Enforces runtime security checks before any simulated tool or adapter is permitted to run."""

    @classmethod
    def get_active_policy(cls, db: Session) -> Optional[SecurityPolicy]:
        return (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.is_active.is_(True))
            .order_by(SecurityPolicy.updated_at.desc())
            .first()
        )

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
        request_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Intercept a proposed tool call, run all security analyzers, enforce decision, and log."""
        start_time = time.perf_counter()
        settings = get_settings()
        policy = cls.get_active_policy(db)
        policy_version = policy.version if policy else 1
        agent_id = external_agent.id if external_agent else None

        schema_ok, normalized_args, schema_msg = validate_tool_schema(
            tool_name, operation, arguments
        )
        arguments = normalized_args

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
            request_id=request_id,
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
            # 0. External Agent Registration, Status, Tool Allowlist & Schema Validation
            agent_check_block_reason: Optional[str] = None
            if external_agent is not None:
                if external_agent.status != "ACTIVE":
                    agent_check_block_reason = (
                        f"External agent '{external_agent.name}' is '{external_agent.status}' "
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
            if not schema_ok and not agent_check_block_reason:
                agent_check_block_reason = schema_msg

            # 1. Intent Alignment
            intent_result = UserIntentAnalyzer.is_action_aligned(
                intent_profile, tool_name, operation, arguments
            )

            # 2. Prompt Injection Analysis
            llm_client = LLMClient.from_db(db) if use_llm_classifier else None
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
                use_llm=use_llm_classifier,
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
                    "reason": agent_check_block_reason,
                }
            else:
                policy_eval = PolicyEngine.evaluate(
                    policy=policy,
                    user=user,
                    tool_name=tool_name,
                    operation=operation,
                    arguments=arguments,
                    intent_result=intent_result,
                    injection_result=injection_result,
                    provenance_summary=provenance_summary,
                    sensitive_result=sensitive_result,
                )
        except Exception as exc:
            fail_closed = policy.fail_closed if policy else settings.GATEWAY_FAIL_CLOSED
            if fail_closed:
                intent_result = {"intent_match": False, "reason": "Security check error."}
                injection_result = {"detected": False, "findings": [], "explanation": str(exc)}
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
                    "reason": f"Fail-closed enforcement triggered due to security check error: {exc}",
                }
            else:
                raise

        decision = policy_eval["decision"]
        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        tool_call.latency_ms = int(latency_ms)

        assessment = SecurityAssessment(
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
                "request_id": request_id,
                "intent": intent_result,
                "injection": {
                    "detected": injection_result.get("detected"),
                    "severity": injection_result.get("severity"),
                    "confidence": injection_result.get("confidence"),
                    "semantic_similarity": injection_result.get("semantic_similarity"),
                    "contextual_assessment": injection_result.get("contextual_assessment"),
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

        if decision == "ALLOW":
            if execute_if_allowed:
                auth_ctx = GatewayAuthorizationContext(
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
            destination = (
                str(arguments.get("recipient") or arguments.get("destination") or "") or None
            )
            owner_id = user.id if user else (external_agent.owner_user_id if external_agent else None)
            if owner_id is not None:
                approval_req = ApprovalRequest(
                    tool_call_id=tool_call.id,
                    requested_by_user_id=owner_id,
                    external_agent_id=agent_id,
                    status="PENDING",
                    payload_hash=payload_hash,
                    policy_version=policy_version,
                    expires_at=datetime.now(timezone.utc)
                    + timedelta(minutes=settings.APPROVAL_TTL_MINUTES),
                    reason=policy_eval["reason"],
                    destination=destination,
                    sensitive_summary=sensitive_result.get("entities", []),
                    provenance_summary=provenance_summary.get("nodes", []),
                )
                db.add(approval_req)
                db.flush()

        else:  # BLOCK
            tool_call.executed = False
            tool_call.execution_status = "BLOCKED"
            tool_call.execution_result = {
                "blocked": True,
                "reason": policy_eval["reason"],
            }

        audit_entry = AuditLog(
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
                "arguments": arguments,
                "external_agent_id": agent_id,
                "request_id": request_id,
                "intent_match": assessment.intent_match,
                "prompt_injection_detected": assessment.prompt_injection_detected,
                "sensitive_data_detected": assessment.sensitive_data_detected,
                "destination_authorized": assessment.destination_authorized,
                "taint_propagated": provenance_summary.get("taint_propagated", False),
                "latency_ms": latency_ms,
                "executed": tool_call.executed,
            },
        )
        db.add(audit_entry)

        # Emit real-time runtime action protection event
        MonitoringService.emit(
            db,
            event_category="RUNTIME_ACTION_PROTECTION",
            event_type=f"TOOL_CALL_{decision}",
            severity=policy_eval.get("risk_level", "LOW") if decision != "ALLOW" else "INFO",
            source_type="EXTERNAL_AGENT" if external_agent else "PLAYGROUND",
            agent_id=agent_id,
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
            "execution_result": execution_result,
            "approval_request_id": approval_req.id if approval_req else None,
            "audit_reference": audit_entry.id,
            "latency_ms": latency_ms,
            "check_details": assessment.check_details,
            "injection_findings": assessment.injection_findings,
            "sensitive_entities": assessment.sensitive_entities,
            "provenance_chain": assessment.provenance_chain,
        }
