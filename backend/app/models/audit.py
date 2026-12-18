"""Append-only AuditLog and LLM ModelConfiguration ORM models."""

from typing import Optional

from sqlalchemy import Boolean, Float, ForeignKey, Integer, JSON, String, Text, event
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, generate_uuid


class AuditLog(Base, TimestampMixin):
    """Append-only security audit event log."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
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
