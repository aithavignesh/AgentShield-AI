"""AI Agent session, task, and intercepted tool call ORM models."""

from typing import List, Optional

from sqlalchemy import Boolean, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, generate_uuid


class AgentSession(Base, TimestampMixin):
    """Conversational / execution session for an AI agent user."""

    __tablename__ = "agent_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True
    )
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="ACTIVE", index=True)
    session_metadata: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    user: Mapped["User"] = relationship("User", back_populates="agent_sessions")
    tasks: Mapped[List["AgentTask"]] = relationship(
        "AgentTask", back_populates="session", cascade="all, delete-orphan"
    )
    tool_calls: Mapped[List["ToolCall"]] = relationship(
        "ToolCall", back_populates="session", cascade="all, delete-orphan"
    )


class AgentTask(Base, TimestampMixin):
    """Single user prompt execution plan and final synthesized response."""

    __tablename__ = "agent_tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    session_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_sessions.id"), nullable=False, index=True
    )
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    user_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    intent_profile: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    execution_plan: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    final_response: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="COMPLETED", index=True
    )

    session: Mapped["AgentSession"] = relationship("AgentSession", back_populates="tasks")
    tool_calls: Mapped[List["ToolCall"]] = relationship(
        "ToolCall", back_populates="task", cascade="all, delete-orphan"
    )


class ToolCall(Base, TimestampMixin):
    """Every proposed tool call intercepted by AgentShield prior to execution."""

    __tablename__ = "tool_calls"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    action_code: Mapped[str] = mapped_column(
        String(32), unique=True, nullable=False, index=True
    )  # e.g. ACT-0001
    session_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_sessions.id"), nullable=False, index=True
    )
    task_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("agent_tasks.id"), nullable=True, index=True
    )
    external_agent_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("external_agents.id"), nullable=True, index=True
    )
    source_agent_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("external_agents.id"), nullable=True, index=True
    )
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    request_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    amount_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    tool_schema_validated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    operation: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    arguments: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    origin_source_type: Mapped[str] = mapped_column(
        String(50), nullable=False, default="USER_INPUT"
    )
    executed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    execution_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="PENDING", index=True
    )  # PENDING | EXECUTED | BLOCKED | AWAITING_APPROVAL | REJECTED
    execution_result: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    session: Mapped["AgentSession"] = relationship("AgentSession", back_populates="tool_calls")
    task: Mapped[Optional["AgentTask"]] = relationship("AgentTask", back_populates="tool_calls")
    assessment: Mapped[Optional["SecurityAssessment"]] = relationship(
        "SecurityAssessment", back_populates="tool_call", uselist=False
    )
    approval_request: Mapped[Optional["ApprovalRequest"]] = relationship(
        "ApprovalRequest", back_populates="tool_call", uselist=False
    )
