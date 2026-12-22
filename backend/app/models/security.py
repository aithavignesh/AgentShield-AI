"""Data provenance, security policy, and security assessment ORM models."""

from typing import Optional

from sqlalchemy import Boolean, Float, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, generate_uuid


class ProvenanceRecord(Base, TimestampMixin):
    """Lineage node tracking content origin, trust, sensitivity, and parent derivations."""

    __tablename__ = "provenance_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    session_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("agent_sessions.id"), nullable=True, index=True
    )
    tool_call_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("tool_calls.id"), nullable=True, index=True
    )
    agent_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)
    source_url: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    content_preview: Mapped[str] = mapped_column(Text, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(
        String(50), nullable=False, index=True
    )  # USER_INPUT | TRUSTED_DOCUMENT | UNTRUSTED_EMAIL | EXTERNAL_WEB_CONTENT | DATABASE_RECORD | AI_GENERATED_CONTENT | SYSTEM_POLICY
    source_document_id: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    source_label: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    trust_classification: Mapped[str] = mapped_column(
        String(30), nullable=False, default="UNTRUSTED", index=True
    )  # TRUSTED | SEMI_TRUSTED | UNTRUSTED
    sensitivity_classification: Mapped[str] = mapped_column(
        String(30), nullable=False, default="INTERNAL", index=True
    )  # PUBLIC | INTERNAL | CONFIDENTIAL | RESTRICTED
    parent_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    processing_history: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    taint_propagated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class SecurityPolicy(Base, TimestampMixin):
    """Configurable security policy rules enforced deterministically by the gateway."""

    __tablename__ = "security_policies"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_policy_org_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    allowed_tools: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    restricted_tools: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    allowed_destinations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    blocked_destinations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    blocked_operations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    absolute_blocked_operations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    approval_required_actions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    sensitive_classifications: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    block_untrusted_external_transfer: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    block_prompt_injection: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    fail_closed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    dlp_redact_sensitive_args: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    allow_self_approval: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    approval_amount_threshold_usd: Mapped[float] = mapped_column(Float, default=500.0, nullable=False)
    require_multi_level_above_usd: Mapped[float] = mapped_column(Float, default=2500.0, nullable=False)
    allowed_hours_utc: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    department_restrictions: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class SecurityAssessment(Base, TimestampMixin):
    """Structured gateway evaluation result for a single intercepted tool call."""

    __tablename__ = "security_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    tool_call_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tool_calls.id"), unique=True, nullable=False, index=True
    )
    policy_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("security_policies.id"), nullable=True, index=True
    )
    action_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    action_name: Mapped[str] = mapped_column(String(120), nullable=False)
    origin_source: Mapped[str] = mapped_column(String(64), nullable=False)
    intent_match: Mapped[bool] = mapped_column(Boolean, nullable=False)
    sensitive_data_detected: Mapped[bool] = mapped_column(Boolean, nullable=False)
    sensitive_entities: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    destination_authorized: Mapped[bool] = mapped_column(Boolean, nullable=False)
    prompt_injection_detected: Mapped[bool] = mapped_column(Boolean, nullable=False)
    injection_findings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_level: Mapped[str] = mapped_column(
        String(20), nullable=False, default="LOW", index=True
    )  # LOW | MEDIUM | HIGH | CRITICAL
    decision: Mapped[str] = mapped_column(
        String(30), nullable=False, index=True
    )  # ALLOW | BLOCK | REQUIRE_APPROVAL
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    provenance_chain: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    check_details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    tool_call: Mapped["ToolCall"] = relationship("ToolCall", back_populates="assessment")
