"""AgentShield AI 3.0 ORM models: SecurityIncident, IncidentNote, NotificationPreference."""

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, generate_uuid


class SecurityIncident(Base, TimestampMixin):
    """Grouped high-risk or blocked security event cluster with investigation tracking."""

    __tablename__ = "security_incidents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    incident_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(
        String(20), nullable=False, default="HIGH", index=True
    )  # MEDIUM | HIGH | CRITICAL
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="OPEN", index=True
    )  # OPEN | INVESTIGATING | RESOLVED
    category: Mapped[str] = mapped_column(
        String(64), nullable=False, default="POLICY_VIOLATION", index=True
    )
    agent_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("external_agents.id"), nullable=True, index=True
    )
    primary_tool: Mapped[str] = mapped_column(String(80), nullable=False, default="gateway")
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    affected_agents: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    affected_tools: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    timeline_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    first_seen_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )


class IncidentNote(Base, TimestampMixin):
    """Analyst investigation note attached to a SecurityIncident."""

    __tablename__ = "incident_notes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True
    )
    author_email: Mapped[str] = mapped_column(String(255), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)


class NotificationPreference(Base, TimestampMixin):
    """Per-user notification preferences for security alerts and approvals."""

    __tablename__ = "notification_preferences"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), unique=True, nullable=False, index=True
    )
    notify_critical_blocks: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notify_pending_approvals: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notify_agent_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notify_connector_errors: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    digest_frequency: Mapped[str] = mapped_column(String(24), nullable=False, default="realtime")
