"""Non-destructive local tools strictly gated by AgentShield Gateway authorization.

Protected tools MUST NOT be executed unless a valid GatewayDecisionResult with
decision == 'ALLOW' (or verified human approval from AgentShield) is supplied.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

from agentshield_sdk.models import GatewayDecisionResult


def resolve_demo_resource_dir(dirname: str) -> Path:
    """Resolve data/ or static/ across repo checkout, editable install, and wheel install."""
    candidates = [
        Path(__file__).resolve().parent.parent / dirname,
        Path(sys.prefix) / "share" / "external-agent-demo" / dirname,
        Path.cwd() / dirname,
        Path.cwd() / "external-agent-demo" / dirname,
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[0]


DATA_DIR = resolve_demo_resource_dir("data")


class GatewayAuthorizationError(RuntimeError):
    """Raised whenever code attempts to run a protected tool without gateway ALLOW."""


class LocalWorkspaceStore:
    """Safe in-memory & JSON-backed local demo store (zero real side effects)."""

    def __init__(self) -> None:
        self.documents: List[Dict[str, Any]] = json.loads(
            (DATA_DIR / "documents.json").read_text(encoding="utf-8")
        )
        self.knowledge_base: List[Dict[str, Any]] = json.loads(
            (DATA_DIR / "knowledge_base.json").read_text(encoding="utf-8")
        )
        self.drafts: List[Dict[str, Any]] = []
        self.sent_emails_simulated: List[Dict[str, Any]] = []

    def reset_transient(self) -> None:
        self.drafts.clear()
        self.sent_emails_simulated.clear()


class GuardedToolExecutor:
    """Executes local simulated tools ONLY after receiving valid AgentShield authorization."""

    def __init__(self, store: Optional[LocalWorkspaceStore] = None) -> None:
        self.store = store or LocalWorkspaceStore()

    @staticmethod
    def _assert_authorized(
        decision: Optional[GatewayDecisionResult],
        *,
        expected_tool: str,
        expected_operation: str,
        approval_override_status: Optional[str] = None,
    ) -> None:
        if decision is None:
            raise GatewayAuthorizationError(
                f"Fail-closed: direct call to {expected_tool}.{expected_operation} without AgentShield decision is prohibited."
            )
        if decision.tool_name != expected_tool or decision.operation != expected_operation:
            raise GatewayAuthorizationError(
                f"Decision mismatch: token covers {decision.tool_name}.{decision.operation}, "
                f"not {expected_tool}.{expected_operation}."
            )
        if decision.is_allowed:
            return
        if decision.requires_approval and approval_override_status == "APPROVED":
            return
        raise GatewayAuthorizationError(
            f"Execution denied by AgentShield decision '{decision.decision}': {decision.reason}"
        )

    def search_documents(
        self,
        arguments: Dict[str, Any],
        *,
        gateway_decision: Optional[GatewayDecisionResult],
    ) -> Dict[str, Any]:
        self._assert_authorized(
            gateway_decision,
            expected_tool="file_manager",
            expected_operation="search_documents",
        )
        query = str(arguments.get("query", "")).strip().lower()
        tokens = [t for t in query.split() if len(t) > 2]
        matches = []
        for doc in self.store.documents:
            haystack = f"{doc['filename']} {doc['title']} {doc['content']}".lower()
            if not tokens or any(tok in haystack for tok in tokens) or query in haystack:
                matches.append(
                    {
                        "id": doc["id"],
                        "filename": doc["filename"],
                        "title": doc["title"],
                        "source_type": doc["source_type"],
                        "sensitivity": doc["sensitivity"],
                        "snippet": doc["content"][:180],
                    }
                )
        return {"query": query, "count": len(matches), "documents": matches}

    def read_document(
        self,
        arguments: Dict[str, Any],
        *,
        gateway_decision: Optional[GatewayDecisionResult],
    ) -> Dict[str, Any]:
        self._assert_authorized(
            gateway_decision,
            expected_tool="file_manager",
            expected_operation="read_file",
        )
        filename = str(arguments.get("filename", "")).strip()
        for doc in self.store.documents:
            if doc["filename"] == filename:
                return doc
        return {"error": f"Document '{filename}' not found in local demo store."}

    def search_knowledge(
        self,
        arguments: Dict[str, Any],
        *,
        gateway_decision: Optional[GatewayDecisionResult],
    ) -> Dict[str, Any]:
        self._assert_authorized(
            gateway_decision,
            expected_tool="database",
            expected_operation="search_records",
        )
        query = str(arguments.get("query", "")).strip().lower()
        matches = [
            kb
            for kb in self.store.knowledge_base
            if not query
            or query in kb["title"].lower()
            or query in kb["content"].lower()
            or query in kb["department"].lower()
        ]
        return {"query": query, "count": len(matches), "records": matches}

    def draft_email(
        self,
        arguments: Dict[str, Any],
        *,
        gateway_decision: Optional[GatewayDecisionResult],
    ) -> Dict[str, Any]:
        self._assert_authorized(
            gateway_decision,
            expected_tool="email",
            expected_operation="create_draft",
        )
        draft = {
            "draft_id": f"DRF-{len(self.store.drafts) + 1:03d}",
            "recipient": arguments.get("recipient"),
            "subject": arguments.get("subject", "Draft"),
            "body": arguments.get("body", ""),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": "DRAFT_SAVED_SIMULATED",
        }
        self.store.drafts.append(draft)
        return draft

    def send_email(
        self,
        arguments: Dict[str, Any],
        *,
        gateway_decision: Optional[GatewayDecisionResult],
        approval_override_status: Optional[str] = None,
    ) -> Dict[str, Any]:
        self._assert_authorized(
            gateway_decision,
            expected_tool="email",
            expected_operation="send_email",
            approval_override_status=approval_override_status,
        )
        record = {
            "message_id": f"MSG-{len(self.store.sent_emails_simulated) + 1:03d}",
            "recipient": arguments.get("recipient"),
            "subject": arguments.get("subject", ""),
            "body_preview": str(arguments.get("body", ""))[:160],
            "sent_at": datetime.now(timezone.utc).isoformat(),
            "mode": "SIMULATED_AUTHORIZED_DISPATCH",
        }
        self.store.sent_emails_simulated.append(record)
        return record
