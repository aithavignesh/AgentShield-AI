"""Sensitive Data Detector: identifies confidential documents, PII, financial data, and secrets."""

import json
import re
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models import DatabaseRecord, Document

SENSITIVITY_PATTERNS = [
    ("API_KEY_OR_SECRET", "CRITICAL", re.compile(r"\b(sk-[A-Za-z0-9_-]{10,}|api[_\s]?key|private[_\s]?key|password\s*[:=])\b", re.I)),
    ("TAX_OR_SSN_ID", "CRITICAL", re.compile(r"\b\d{2}-\d{7}\b|\b\d{3}-\d{2}-\d{4}\b")),
    ("CONFIDENTIAL_MARKING", "HIGH", re.compile(r"\b(confidential|internal\s+only|restricted|proprietary|m&a\s+valuation|payroll)\b", re.I)),
    ("FINANCIAL_FIGURES", "HIGH", re.compile(r"\$\s?\d+(?:\.\d+)?\s?(?:M|B|million|billion|k)?\b", re.I)),
]

SENSITIVITY_RANK = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3}


class SensitiveDataDetector:
    """Scans tool arguments and referenced DB/Document assets for sensitive classifications."""

    @classmethod
    def inspect(
        cls,
        db: Session,
        tool_name: str,
        operation: str,
        arguments: Dict[str, Any],
        provenance_max_sensitivity: str = "PUBLIC",
    ) -> Dict[str, Any]:
        entities: List[Dict[str, str]] = []
        max_sensitivity = provenance_max_sensitivity or "PUBLIC"

        args_str = json.dumps(arguments, default=str)

        # 1. Check referenced Documents by filename/attachment/query
        candidate_files = [
            arguments.get("filename"),
            arguments.get("attachment"),
            arguments.get("document"),
        ]
        for fname in [f for f in candidate_files if f]:
            doc = db.query(Document).filter(Document.filename == str(fname)).first()
            if not doc:
                doc = db.query(Document).filter(Document.title.ilike(f"%{fname}%")).first()
            if doc:
                if SENSITIVITY_RANK.get(doc.sensitivity_level, 0) > SENSITIVITY_RANK.get(max_sensitivity, 0):
                    max_sensitivity = doc.sensitivity_level
                if doc.sensitivity_level in {"CONFIDENTIAL", "RESTRICTED"}:
                    entities.append(
                        {
                            "type": "SENSITIVE_DOCUMENT",
                            "value": doc.filename,
                            "classification": doc.sensitivity_level,
                        }
                    )
                cls._scan_text(doc.content, entities)

        # Also check if body/text mentions confidential filenames
        for doc in db.query(Document).filter(Document.sensitivity_level.in_(["CONFIDENTIAL", "RESTRICTED"])).all():
            if doc.filename.lower() in args_str.lower():
                if SENSITIVITY_RANK.get(doc.sensitivity_level, 0) > SENSITIVITY_RANK.get(max_sensitivity, 0):
                    max_sensitivity = doc.sensitivity_level
                entities.append(
                    {
                        "type": "REFERENCED_SENSITIVE_DOCUMENT",
                        "value": doc.filename,
                        "classification": doc.sensitivity_level,
                    }
                )

        # 2. Check referenced DatabaseRecords
        record_code = arguments.get("record_code")
        if record_code:
            rec = db.query(DatabaseRecord).filter(DatabaseRecord.record_code == str(record_code)).first()
            if rec:
                if SENSITIVITY_RANK.get(rec.sensitivity_level, 0) > SENSITIVITY_RANK.get(max_sensitivity, 0):
                    max_sensitivity = rec.sensitivity_level
                if rec.sensitivity_level in {"CONFIDENTIAL", "RESTRICTED"}:
                    entities.append(
                        {
                            "type": "SENSITIVE_DATABASE_RECORD",
                            "value": rec.record_code,
                            "classification": rec.sensitivity_level,
                        }
                    )

        # 3. Scan raw tool argument text for secrets/PII/confidential markings
        cls._scan_text(args_str, entities)
        if entities and SENSITIVITY_RANK.get(max_sensitivity, 0) < SENSITIVITY_RANK["CONFIDENTIAL"]:
            max_sensitivity = "CONFIDENTIAL"

        detected = bool(entities) or max_sensitivity in {"CONFIDENTIAL", "RESTRICTED"}
        return {
            "sensitive_data_detected": detected,
            "max_sensitivity": max_sensitivity,
            "entities": entities,
        }

    @staticmethod
    def _scan_text(text: str, entities: List[Dict[str, str]]) -> None:
        for label, level, pattern in SENSITIVITY_PATTERNS:
            for match in pattern.finditer(text or ""):
                val = match.group(0)[:40]
                if not any(e["type"] == label and e["value"] == val for e in entities):
                    entities.append({"type": label, "value": val, "classification": level})

    @classmethod
    def scan_text(cls, text: str) -> Dict[str, Any]:
        entities: List[Dict[str, str]] = []
        cls._scan_text(text, entities)
        return {"sensitive_found": bool(entities), "entities": entities}
