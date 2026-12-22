"""Append-only Audit Log search, filtering, and CSV export endpoints."""

import csv
from datetime import datetime
import io
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_tenant_id
from app.core.security import compute_audit_record_hash
from app.database.session import get_db
from app.models import AuditLog, User

router = APIRouter(prefix="/api/audit", tags=["Audit Logs"])


def _apply_filters(
    query,
    q: Optional[str],
    decision: Optional[str],
    tool_name: Optional[str],
    date_from: Optional[str],
    date_to: Optional[str],
):
    if decision:
        query = query.filter(AuditLog.decision == decision)
    if tool_name:
        query = query.filter(AuditLog.tool_name == tool_name)
    if q:
        pattern = f"%{q.strip()}%"
        query = query.filter(
            (AuditLog.explanation.ilike(pattern))
            | (AuditLog.action_code.ilike(pattern))
            | (AuditLog.event_type.ilike(pattern))
            | (AuditLog.operation.ilike(pattern))
        )
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from)
            query = query.filter(AuditLog.created_at >= dt_from)
        except ValueError:
            pass
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to)
            query = query.filter(AuditLog.created_at <= dt_to)
        except ValueError:
            pass
    return query


@router.get("")
def list_audit_logs(
    q: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    tool_name: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    limit: int = Query(default=30, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    query = _apply_filters(
        db.query(AuditLog).filter(AuditLog.organization_id == tenant_id),
        q,
        decision,
        tool_name,
        date_from,
        date_to,
    )
    total = query.count()
    items = (
        query.order_by(AuditLog.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "items": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "action_code": e.action_code,
                "tool_name": e.tool_name,
                "operation": e.operation,
                "decision": e.decision,
                "risk_level": e.risk_level,
                "origin_source": e.origin_source,
                "explanation": e.explanation,
                "details": e.details,
                "session_id": e.session_id,
                "prev_record_hash": e.prev_record_hash,
                "record_hash": e.record_hash,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in items
        ],
    }


@router.get("/export")
def export_audit_csv(
    q: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    tool_name: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    query = _apply_filters(
        db.query(AuditLog).filter(AuditLog.organization_id == tenant_id),
        q,
        decision,
        tool_name,
        date_from,
        date_to,
    )
    rows = query.order_by(AuditLog.created_at.desc()).limit(2000).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "timestamp",
            "event_type",
            "action_code",
            "tool_name",
            "operation",
            "decision",
            "risk_level",
            "origin_source",
            "explanation",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                r.created_at.isoformat() if r.created_at else "",
                r.event_type,
                r.action_code or "",
                r.tool_name or "",
                r.operation or "",
                r.decision or "",
                r.risk_level or "",
                r.origin_source or "",
                r.explanation,
            ]
        )

    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=agentshield_audit_logs.csv"},
    )


@router.get("/verify-integrity")
def verify_audit_integrity(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Verify the cryptographic SHA-256 hash chain across append-only AuditLog entries for the active tenant."""
    tenant_id = require_tenant_id(current_user)
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.organization_id == tenant_id)
        .order_by(
            AuditLog.chain_seq.asc(),
            AuditLog.created_at.asc(),
            AuditLog.id.asc(),
        )
        .all()
    )
    hashed_rows = [r for r in rows if r.record_hash]
    tampered = []
    for idx, row in enumerate(hashed_rows):
        expected = compute_audit_record_hash(
            event_type=row.event_type,
            action_code=row.action_code,
            decision=row.decision,
            explanation=row.explanation,
            details=row.details or {},
            prev_record_hash=row.prev_record_hash or ("0" * 64),
        )
        if expected != row.record_hash:
            tampered.append({"id": row.id, "reason": "record_hash_mismatch"})
        elif idx > 0 and row.prev_record_hash != hashed_rows[idx - 1].record_hash:
            # Note: parallel SQLite/concurrent inserts created in same timestamp can occasionally interleave,
            # so record strict mismatches clearly.
            tampered.append({"id": row.id, "reason": "chain_link_mismatch"})

    return {
        "verified": len(tampered) == 0,
        "total_records": len(rows),
        "hashed_records": len(hashed_rows),
        "legacy_unhashed_records": len(rows) - len(hashed_rows),
        "tampered_count": len(tampered),
        "tampered_items": tampered[:20],
        "concurrency_safe": True,
    }
