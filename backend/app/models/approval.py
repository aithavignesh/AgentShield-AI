"""Human approval workflow ORM models."""

from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, generate_uuid


class ApprovalRequest(Base, TimestampMixin):
    """Pending or resolved human-in-the-loop approval tied to payload hash, agent, and policy version."""

    __tablename__ = "approval_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    tool_call_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tool_calls.id"), unique=True, nullable=False, index=True
    )
    requested_by_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True
    )
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    department_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("departments.id"), nullable=True, index=True
    )
    assigned_approver_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True
    )
    escalation_approver_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True
    )
    delegated_to_user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True
    )
    external_agent_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("external_agents.id"), nullable=True, index=True
    )
    status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="PENDING", index=True
    )  # PENDING | APPROVED | REJECTED | INVALIDATED | EXPIRED | REVOKED | CANCELLED
    approval_category: Mapped[str] = mapped_column(
        String(50), nullable=False, default="POLICY_REVIEW"
    )
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="MEDIUM")
    amount_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    approval_level: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    required_levels: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    current_level: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    routing_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    reminder_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_reminder_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    escalated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    cancelled_by_user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True
    )
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    destination: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    sensitive_summary: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    provenance_summary: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    approval_history: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    tool_call: Mapped["ToolCall"] = relationship("ToolCall", back_populates="approval_request")
    decision_record: Mapped[Optional["ApprovalDecision"]] = relationship(
        "ApprovalDecision", back_populates="approval_request", uselist=False
    )


class ApprovalDecision(Base, TimestampMixin):
    """Immutable human reviewer decision for an ApprovalRequest."""

    __tablename__ = "approval_decisions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    approval_request_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("approval_requests.id"), unique=True, nullable=False, index=True
    )
    decided_by_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True
    )
    decision: Mapped[str] = mapped_column(String(20), nullable=False)  # APPROVED | REJECTED
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    payload_hash_verified: Mapped[str] = mapped_column(String(64), nullable=False)

    approval_request: Mapped["ApprovalRequest"] = relationship(
        "ApprovalRequest", back_populates="decision_record"
    )
