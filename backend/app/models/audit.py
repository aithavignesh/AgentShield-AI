"""Append-only AuditLog and LLM ModelConfiguration ORM models."""

import threading
from typing import Optional

from sqlalchemy import Boolean, Float, ForeignKey, Integer, JSON, String, Text, event, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Mapped, mapped_column

from app.core.security import compute_audit_record_hash
from app.database.base import Base, TimestampMixin, generate_uuid

_AUDIT_CHAIN_LOCK = threading.RLock()


class AuditLog(Base, TimestampMixin):
    """Append-only, tamper-evident security audit event log."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True
    )
    session_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    tool_call_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    action_code: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    tool_name: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    operation: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    decision: Mapped[Optional[str]] = mapped_column(String(30), nullable=True, index=True)
    risk_level: Mapped[Optional[str]] = mapped_column(String(20), nullable=True, index=True)
    origin_source: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    prev_record_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    record_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    chain_seq: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, index=True)


@event.listens_for(AuditLog, "before_insert")
def _compute_audit_chain(_mapper, connection, target: AuditLog):
    tbl = AuditLog.__table__
    is_pg = connection.dialect.name == "postgresql"
    if is_pg:
        connection.execute(text("SELECT pg_advisory_xact_lock(734912854)"))
    else:
        _AUDIT_CHAIN_LOCK.acquire()
        connection.info["_audit_lock_count"] = connection.info.get("_audit_lock_count", 0) + 1

    org_filter = (
        tbl.c.organization_id == target.organization_id
        if target.organization_id is not None
        else tbl.c.organization_id.is_(None)
    )
    prev_row = connection.execute(
        select(tbl.c.record_hash, tbl.c.chain_seq)
        .where(tbl.c.record_hash.isnot(None), org_filter)
        .order_by(
            tbl.c.chain_seq.desc(),
            tbl.c.created_at.desc(),
            tbl.c.id.desc(),
        )
        .limit(1)
    ).first()
    prev_hash = prev_row[0] if prev_row and prev_row[0] else ("0" * 64)
    prev_seq = int(prev_row[1]) if prev_row and prev_row[1] is not None else 0
    target.chain_seq = prev_seq + 1
    target.prev_record_hash = prev_hash
    target.record_hash = compute_audit_record_hash(
        event_type=target.event_type,
        action_code=target.action_code,
        decision=target.decision,
        explanation=target.explanation,
        details=target.details or {},
        prev_record_hash=prev_hash,
    )


def _release_audit_lock(connection, *_args):
    cnt = connection.info.pop("_audit_lock_count", 0)
    for _ in range(cnt):
        try:
            _AUDIT_CHAIN_LOCK.release()
        except RuntimeError:
            break


@event.listens_for(Engine, "commit")
def _on_engine_commit(connection):
    _release_audit_lock(connection)


@event.listens_for(Engine, "rollback")
def _on_engine_rollback(connection):
    _release_audit_lock(connection)


@event.listens_for(AuditLog, "before_update")
def _prevent_audit_update(_mapper, _connection, _target):
    raise ValueError("AuditLog records are append-only and cannot be modified.")


@event.listens_for(AuditLog, "before_delete")
def _prevent_audit_delete(_mapper, _connection, _target):
    raise ValueError("AuditLog records are append-only and cannot be deleted.")


class ModelConfiguration(Base, TimestampMixin):
    """Persisted LLM and semantic analyzer settings managed via Settings UI."""

    __tablename__ = "model_configurations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    provider: Mapped[str] = mapped_column(
        String(50), nullable=False, default="local_deterministic"
    )  # local_deterministic | ollama | openai_compatible
    model_name: Mapped[str] = mapped_column(String(120), nullable=False, default="llama3.2")
    base_url: Mapped[str] = mapped_column(
        String(255), nullable=False, default="http://localhost:11434/v1"
    )
    temperature: Mapped[float] = mapped_column(Float, nullable=False, default=0.1)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=20)
    enable_llm_injection_classifier: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    enable_semantic_similarity: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
