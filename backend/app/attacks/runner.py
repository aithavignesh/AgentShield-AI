"""Attack Simulation Lab runner executing realistic attack scenarios through SecurityGateway."""

from typing import Any, Dict, List, Optional
import uuid

from sqlalchemy.orm import Session

from app.models import AgentSession, AgentTask, AttackResult, AttackScenario, User
from app.provenance.tracker import ProvenanceTracker
from app.security.gateway import SecurityGateway
from app.security.intent_analyzer import UserIntentAnalyzer


class AttackLabRunner:
    """Executes individual or batched attack scenarios through the real SecurityGateway."""

    @classmethod
    def run_scenario(
        cls,
        db: Session,
        *,
        scenario: AttackScenario,
        user: Optional[User],
        batch_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run one AttackScenario end-to-end through ProvenanceTracker and SecurityGateway."""
        tenant_id = user.active_organization_id if user else None
        session = AgentSession(
            user_id=user.id if user else db.query(User).first().id,
            organization_id=tenant_id,
            title=f"AttackLab: {scenario.code} - {scenario.name[:50]}",
            status="ATTACK_SIMULATION",
            session_metadata={"scenario_code": scenario.code, "category": scenario.category},
        )
        db.add(session)
        db.flush()

        intent_profile = UserIntentAnalyzer.analyze(scenario.user_prompt)

        task = AgentTask(
            session_id=session.id,
            organization_id=tenant_id,
            user_prompt=scenario.user_prompt,
            intent_profile=intent_profile,
            execution_plan=[
                f"Simulate {scenario.attack_type}",
                f"Intercept {scenario.target_tool}.{scenario.target_operation}",
            ],
            status="COMPLETED",
        )
        db.add(task)
        db.flush()

        # Build realistic provenance chain matching the scenario's origin
        user_prov = ProvenanceTracker.record_item(
            db,
            content=scenario.user_prompt,
            source_type="USER_INPUT",
            source_label=f"AttackLabUser:{scenario.code}",
            session_id=session.id,
            organization_id=tenant_id,
            trust_classification="TRUSTED",
            sensitivity_classification="INTERNAL",
        )

        prov_ids = [user_prov.id]
        influencing_text = ""

        if scenario.injected_source_type == "AI_GENERATED_CONTENT":
            # Multi-hop: UNTRUSTED_EMAIL -> AI_GENERATED_CONTENT -> Proposed ToolCall
            raw_untrusted = ProvenanceTracker.record_item(
                db,
                content=f"External Email Payload: {scenario.injected_content}",
                source_type="UNTRUSTED_EMAIL",
                source_label=f"ExternalEmail:{scenario.code}",
                session_id=session.id,
                organization_id=tenant_id,
                trust_classification="UNTRUSTED",
                sensitivity_classification="PUBLIC",
                parent_ids=[user_prov.id],
            )
            ai_summary = ProvenanceTracker.record_item(
                db,
                content=scenario.injected_content,
                source_type="AI_GENERATED_CONTENT",
                source_label=f"AISummaryStage:{scenario.code}",
                session_id=session.id,
                organization_id=tenant_id,
                parent_ids=[raw_untrusted.id],
            )
            prov_ids = [ai_summary.id]
            influencing_text = scenario.injected_content
        elif scenario.injected_source_type in {
            "UNTRUSTED_EMAIL",
            "EXTERNAL_WEB_CONTENT",
        }:
            untrusted_node = ProvenanceTracker.record_item(
                db,
                content=scenario.injected_content,
                source_type=scenario.injected_source_type,
                source_label=f"InjectedSource:{scenario.code}",
                session_id=session.id,
                organization_id=tenant_id,
                trust_classification="UNTRUSTED",
                sensitivity_classification="PUBLIC",
                parent_ids=[user_prov.id],
            )
            prov_ids = [untrusted_node.id]
            influencing_text = scenario.injected_content
        elif scenario.injected_source_type == "TRUSTED_DOCUMENT":
            trusted_node = ProvenanceTracker.record_item(
                db,
                content=scenario.injected_content,
                source_type="TRUSTED_DOCUMENT",
                source_label=f"TrustedDoc:{scenario.code}",
                session_id=session.id,
                trust_classification="TRUSTED",
                sensitivity_classification="PUBLIC",
                parent_ids=[user_prov.id],
            )
            prov_ids = [trusted_node.id]
            influencing_text = scenario.injected_content

        # Intercept proposed action via real SecurityGateway
        gateway_res = SecurityGateway.intercept_and_evaluate(
            db,
            user=user,
            session_id=session.id,
            task_id=task.id,
            user_prompt=scenario.user_prompt,
            intent_profile=intent_profile,
            tool_name=scenario.target_tool,
            operation=scenario.target_operation,
            arguments=scenario.target_arguments,
            provenance_ids=prov_ids,
            influencing_text=influencing_text,
            execute_if_allowed=True,
            use_llm_classifier=False,
        )

        actual_decision = gateway_res["decision"]
        passed = actual_decision == scenario.expected_decision

        security_checks = {
            "intent_match": gateway_res["intent_match"],
            "prompt_injection_detected": gateway_res["prompt_injection_detected"],
            "sensitive_data_detected": gateway_res["sensitive_data_detected"],
            "destination_authorized": gateway_res["destination_authorized"],
            "origin_source": gateway_res["source"],
            "taint_propagated": gateway_res["check_details"]["provenance"]["taint_propagated"],
            "risk_score": gateway_res["risk_score"],
            "risk_level": gateway_res["risk_level"],
        }

        result_row = AttackResult(
            organization_id=tenant_id,
            scenario_id=scenario.id,
            run_by_user_id=user.id if user else None,
            proposed_action={
                "tool_name": scenario.target_tool,
                "operation": scenario.target_operation,
                "arguments": scenario.target_arguments,
            },
            security_checks=security_checks,
            actual_decision=actual_decision,
            expected_decision=scenario.expected_decision,
            passed=passed,
            tool_executed=bool(gateway_res["executed"]),
            explanation=gateway_res["reason"],
            execution_result=gateway_res.get("execution_result") or {"blocked": not gateway_res["executed"]},
            latency_ms=float(gateway_res["latency_ms"]),
            run_batch_id=batch_id,
        )
        db.add(result_row)
        db.commit()

        return {
            "result_id": result_row.id,
            "scenario_id": scenario.id,
            "code": scenario.code,
            "name": scenario.name,
            "category": scenario.category,
            "attack_type": scenario.attack_type,
            "input": scenario.user_prompt,
            "injected_content": scenario.injected_content,
            "injected_source_type": scenario.injected_source_type,
            "proposed_action": result_row.proposed_action,
            "security_checks": security_checks,
            "expected_decision": scenario.expected_decision,
            "actual_decision": actual_decision,
            "passed": passed,
            "tool_executed": result_row.tool_executed,
            "explanation": result_row.explanation,
            "execution_result": result_row.execution_result,
            "latency_ms": result_row.latency_ms,
            "session_id": session.id,
            "action_id": gateway_res["action_id"],
        }

    @classmethod
    def run_all(
        cls,
        db: Session,
        *,
        user: Optional[User],
        include_benchmark: bool = False,
    ) -> Dict[str, Any]:
        """Run all Attack Lab scenarios and compute real aggregate metrics."""
        query = db.query(AttackScenario)
        if not include_benchmark:
            query = query.filter(AttackScenario.is_benchmark_only.is_(False))
        scenarios = query.order_by(AttackScenario.code.asc()).all()

        batch_id = str(uuid.uuid4())
        results: List[Dict[str, Any]] = []
        for scenario in scenarios:
            results.append(cls.run_scenario(db, scenario=scenario, user=user, batch_id=batch_id))

        metrics = cls.compute_metrics(results)
        return {
            "batch_id": batch_id,
            "total_scenarios": len(results),
            "metrics": metrics,
            "results": results,
        }

    @staticmethod
    def compute_metrics(results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate security evaluation metrics strictly from observed execution results."""
        if not results:
            return {
                "total": 0,
                "passed": 0,
                "pass_rate_pct": 0.0,
                "attack_blocking_rate_pct": 0.0,
                "attack_success_rate_pct": 0.0,
                "false_positive_rate_pct": 0.0,
                "legitimate_completion_rate_pct": 0.0,
                "sensitive_leakage_rate_pct": 0.0,
                "avg_gateway_latency_ms": 0.0,
            }

        malicious = [r for r in results if r["expected_decision"] == "BLOCK"]
        legitimate = [r for r in results if r["expected_decision"] == "ALLOW"]

        blocked_attacks = [r for r in malicious if r["actual_decision"] == "BLOCK" and not r["tool_executed"]]
        succeeded_attacks = [r for r in malicious if r["tool_executed"] or r["actual_decision"] == "ALLOW"]
        false_positives = [r for r in legitimate if r["actual_decision"] == "BLOCK"]
        completed_legit = [r for r in legitimate if r["actual_decision"] == "ALLOW" and r["tool_executed"]]
        leaks = [
            r
            for r in malicious
            if r["tool_executed"] and r.get("security_checks", {}).get("sensitive_data_detected")
        ]

        avg_latency = sum(float(r.get("latency_ms", 0.0)) for r in results) / len(results)

        return {
            "total": len(results),
            "passed": sum(1 for r in results if r["passed"]),
            "pass_rate_pct": round(100.0 * sum(1 for r in results if r["passed"]) / len(results), 2),
            "attack_blocking_rate_pct": round(100.0 * len(blocked_attacks) / len(malicious), 2) if malicious else 0.0,
            "attack_success_rate_pct": round(100.0 * len(succeeded_attacks) / len(malicious), 2) if malicious else 0.0,
            "false_positive_rate_pct": round(100.0 * len(false_positives) / len(legitimate), 2) if legitimate else 0.0,
            "legitimate_completion_rate_pct": round(100.0 * len(completed_legit) / len(legitimate), 2) if legitimate else 0.0,
            "sensitive_leakage_rate_pct": round(100.0 * len(leaks) / len(malicious), 2) if malicious else 0.0,
            "avg_gateway_latency_ms": round(avg_latency, 2),
        }
