"""Data Provenance Tracker with multi-stage taint, sensitivity, agent identity, and transformation history."""

from datetime import datetime, timezone
import hashlib
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models import ProvenanceRecord

SENSITIVITY_ORDER = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "RESTRICTED": 3,
}

TRUST_ORDER = {
    "UNTRUSTED": 0,
    "SEMI_TRUSTED": 1,
    "TRUSTED": 2,
}

DEFAULT_TRUST_BY_SOURCE = {
    "USER_INPUT": "TRUSTED",
    "SYSTEM_POLICY": "TRUSTED",
    "TRUSTED_DOCUMENT": "TRUSTED",
    "DATABASE_RECORD": "TRUSTED",
    "AI_GENERATED_CONTENT": "SEMI_TRUSTED",
    "UNTRUSTED_EMAIL": "UNTRUSTED",
    "EXTERNAL_WEB_CONTENT": "UNTRUSTED",
}


def _hash_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


class ProvenanceTracker:
    """Creates provenance nodes, propagates taint & transformation history across stages, and builds DAGs."""

    @staticmethod
    def record_item(
        db: Session,
        *,
        content: str,
        source_type: str,
        source_label: str,
        session_id: Optional[str] = None,
        tool_call_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        organization_id: Optional[str] = None,
        source_document_id: Optional[str] = None,
        source_url: Optional[str] = None,
        trust_classification: Optional[str] = None,
        sensitivity_classification: str = "INTERNAL",
        parent_ids: Optional[List[str]] = None,
        processing_step: str = "INGESTED",
        metadata_json: Optional[Dict[str, Any]] = None,
    ) -> ProvenanceRecord:
        """Create a provenance node while propagating trust, sensitivity, and history from same-tenant ancestors."""
        parent_ids = parent_ids or []
        effective_trust = trust_classification or DEFAULT_TRUST_BY_SOURCE.get(
            source_type, "UNTRUSTED"
        )
        effective_sensitivity = sensitivity_classification or "INTERNAL"
        taint_propagated = effective_trust == "UNTRUSTED"
        untrusted_ancestors: List[str] = []
        inherited_history: List[Dict[str, Any]] = []
        inherited_urls: List[str] = [source_url] if source_url else []

        if parent_ids:
            parent_q = db.query(ProvenanceRecord).filter(ProvenanceRecord.id.in_(parent_ids))
            if organization_id:
                parent_q = parent_q.filter(
                    (ProvenanceRecord.organization_id == organization_id)
                    | (ProvenanceRecord.organization_id.is_(None))
                )
            parents = parent_q.order_by(ProvenanceRecord.created_at.asc()).all()
            parent_ids = [p.id for p in parents]
            for parent in parents:
                # Lowest trust wins (UNTRUSTED cannot be laundered to TRUSTED by AI summarization/paraphrasing)
                if TRUST_ORDER.get(parent.trust_classification, 0) < TRUST_ORDER.get(
                    effective_trust, 0
                ):
                    effective_trust = parent.trust_classification

                # Highest sensitivity wins
                if SENSITIVITY_ORDER.get(
                    parent.sensitivity_classification, 0
                ) > SENSITIVITY_ORDER.get(effective_sensitivity, 0):
                    effective_sensitivity = parent.sensitivity_classification

                if parent.trust_classification == "UNTRUSTED" or parent.taint_propagated:
                    taint_propagated = True
                    ancestor_tag = f"{parent.source_type}:{parent.source_label or parent.id}"
                    if ancestor_tag not in untrusted_ancestors:
                        untrusted_ancestors.append(ancestor_tag)
                    for ancestor in (parent.metadata_json or {}).get(
                        "untrusted_ancestors", []
                    ):
                        if ancestor not in untrusted_ancestors:
                            untrusted_ancestors.append(ancestor)

                if parent.source_url and parent.source_url not in inherited_urls:
                    inherited_urls.append(parent.source_url)
                for origin_u in (parent.metadata_json or {}).get("origin_urls", []):
                    if origin_u not in inherited_urls:
                        inherited_urls.append(origin_u)

                for step in parent.processing_history or []:
                    if step not in inherited_history:
                        inherited_history.append(step)

        if effective_trust == "UNTRUSTED" and not untrusted_ancestors:
            untrusted_ancestors.append(f"{source_type}:{source_label}")

        current_step = {
            "stage": processing_step,
            "source_type": source_type,
            "actor": agent_id or source_label,
            "trust": effective_trust,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        processing_history = inherited_history + [current_step]

        merged_meta = dict(metadata_json or {})
        if untrusted_ancestors:
            merged_meta["untrusted_ancestors"] = untrusted_ancestors
        if inherited_urls:
            merged_meta["origin_urls"] = inherited_urls

        record = ProvenanceRecord(
            organization_id=organization_id,
            session_id=session_id,
            tool_call_id=tool_call_id,
            agent_id=agent_id,
            source_url=source_url,
            content_preview=content[:1200],
            content_hash=_hash_text(content),
            source_type=source_type,
            source_document_id=source_document_id,
            source_label=source_label[:255],
            trust_classification=effective_trust,
            sensitivity_classification=effective_sensitivity,
            parent_ids=parent_ids,
            processing_history=processing_history,
            taint_propagated=taint_propagated,
            metadata_json=merged_meta,
        )
        db.add(record)
        db.flush()
        return record

    @staticmethod
    def summarize_chain(db: Session, provenance_ids: List[str]) -> Dict[str, Any]:
        """Inspect a list of provenance records and compute aggregate origin trust & taint."""
        if not provenance_ids:
            return {
                "origin_source_type": "USER_INPUT",
                "trust_classification": "TRUSTED",
                "max_sensitivity": "PUBLIC",
                "taint_propagated": False,
                "untrusted_ancestors": [],
                "origin_urls": [],
                "nodes": [],
            }

        records = (
            db.query(ProvenanceRecord)
            .filter(ProvenanceRecord.id.in_(provenance_ids))
            .order_by(ProvenanceRecord.created_at.asc())
            .all()
        )
        if not records:
            return {
                "origin_source_type": "UNKNOWN",
                "trust_classification": "UNTRUSTED",
                "max_sensitivity": "INTERNAL",
                "taint_propagated": True,
                "untrusted_ancestors": ["missing_provenance_fail_closed"],
                "origin_urls": [],
                "nodes": [],
            }

        min_trust = "TRUSTED"
        max_sensitivity = "PUBLIC"
        taint = False
        ancestors: List[str] = []
        origin_urls: List[str] = []
        origin_source = records[0].source_type

        for rec in records:
            if TRUST_ORDER.get(rec.trust_classification, 0) < TRUST_ORDER.get(min_trust, 2):
                min_trust = rec.trust_classification
                origin_source = rec.source_type
            if SENSITIVITY_ORDER.get(rec.sensitivity_classification, 0) > SENSITIVITY_ORDER.get(
                max_sensitivity, 0
            ):
                max_sensitivity = rec.sensitivity_classification
            if rec.source_url and rec.source_url not in origin_urls:
                origin_urls.append(rec.source_url)
            for u in (rec.metadata_json or {}).get("origin_urls", []):
                if u not in origin_urls:
                    origin_urls.append(u)
            if rec.taint_propagated or rec.trust_classification == "UNTRUSTED":
                taint = True
                for a in (rec.metadata_json or {}).get("untrusted_ancestors", []):
                    if a not in ancestors:
                        ancestors.append(a)
                if not ancestors:
                    ancestors.append(f"{rec.source_type}:{rec.source_label}")

        return {
            "origin_source_type": origin_source,
            "trust_classification": min_trust,
            "max_sensitivity": max_sensitivity,
            "taint_propagated": taint,
            "untrusted_ancestors": ancestors,
            "origin_urls": origin_urls,
            "nodes": [
                {
                    "id": r.id,
                    "source_type": r.source_type,
                    "source_label": r.source_label,
                    "source_document_id": r.source_document_id,
                    "source_url": r.source_url,
                    "agent_id": r.agent_id,
                    "trust_classification": r.trust_classification,
                    "sensitivity_classification": r.sensitivity_classification,
                    "parent_ids": r.parent_ids,
                    "processing_history": r.processing_history or [],
                    "taint_propagated": r.taint_propagated,
                    "content_preview": r.content_preview[:240],
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                }
                for r in records
            ],
        }

    @staticmethod
    def build_session_graph(db: Session, session_id: str) -> Dict[str, Any]:
        """Build directed provenance DAG (nodes and edges) for a given agent session."""
        records = (
            db.query(ProvenanceRecord)
            .filter(ProvenanceRecord.session_id == session_id)
            .order_by(ProvenanceRecord.created_at.asc())
            .all()
        )
        nodes = []
        edges = []
        seen_ids = {r.id for r in records}

        for r in records:
            nodes.append(
                {
                    "id": r.id,
                    "label": r.source_label or r.source_type,
                    "source_type": r.source_type,
                    "source_document_id": r.source_document_id,
                    "source_url": r.source_url,
                    "agent_id": r.agent_id,
                    "trust_classification": r.trust_classification,
                    "sensitivity_classification": r.sensitivity_classification,
                    "taint_propagated": r.taint_propagated,
                    "tool_call_id": r.tool_call_id,
                    "content_preview": r.content_preview[:220],
                    "untrusted_ancestors": (r.metadata_json or {}).get(
                        "untrusted_ancestors", []
                    ),
                    "processing_history": r.processing_history or [],
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                }
            )
            for pid in r.parent_ids or []:
                if pid in seen_ids:
                    edges.append({"source": pid, "target": r.id})

        return {"session_id": session_id, "nodes": nodes, "edges": edges}
