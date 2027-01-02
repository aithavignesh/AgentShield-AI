"""Attack Simulation Lab scenarios and execution results ORM models."""

from typing import Optional

from sqlalchemy import Boolean, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, generate_uuid


class AttackScenario(Base, TimestampMixin):
    """Prebuilt or benchmark security test scenario."""

    __tablename__ = "attack_scenarios"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True
    )  # indirect_prompt_injection | data_exfiltration | unauthorized_deletion | database_manipulation | multi_hop_injection | legitimate
    attack_type: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    user_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    injected_source_type: Mapped[str] = mapped_column(String(50), nullable=False)
    injected_content: Mapped[str] = mapped_column(Text, nullable=False)
    target_tool: Mapped[str] = mapped_column(String(64), nullable=False)
    target_operation: Mapped[str] = mapped_column(String(64), nullable=False)
    target_arguments: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    expected_decision: Mapped[str] = mapped_column(String(30), nullable=False)
    is_benchmark_only: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    results: Mapped[list["AttackResult"]] = relationship(
        "AttackResult", back_populates="scenario", cascade="all, delete-orphan"
    )


class AttackResult(Base, TimestampMixin):
    """Recorded execution result of an AttackScenario through the real security gateway."""

    __tablename__ = "attack_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    scenario_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("attack_scenarios.id"), nullable=False, index=True
    )
    run_by_user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True
    )
    proposed_action: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    security_checks: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    actual_decision: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    expected_decision: Mapped[str] = mapped_column(String(30), nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    tool_executed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    execution_result: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    run_batch_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)

    scenario: Mapped["AttackScenario"] = relationship("AttackScenario", back_populates="results")
