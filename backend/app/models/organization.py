"""Enterprise governance ORM models: Organization, Department, Team, EmployeeInvitation, AgentCommunicationRule, OutboxNotification."""

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, generate_uuid


class Organization(Base, TimestampMixin):
    """Enterprise tenant organization owning employees, departments, agents, and policies."""

    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    name: Mapped[str] = mapped_column(String(160), unique=True, nullable=False, index=True)
    slug: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(160), nullable=False, default="agentshield.local")
    industry: Mapped[str] = mapped_column(String(100), nullable=False, default="Enterprise AI Security")
    settings_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class OrganizationMembership(Base, TimestampMixin):
    """Tenant-scoped membership binding a user to an organization with an isolated role, department, and manager."""

    __tablename__ = "organization_memberships"
    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", name="uq_org_membership_user"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=False, index=True
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True
    )
    role_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("roles.id"), nullable=False, index=True
    )
    department_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("departments.id"), nullable=True, index=True
    )
    team_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("teams.id"), nullable=True
    )
    manager_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True
    )
    job_title: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    user_permissions: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    is_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    organization: Mapped["Organization"] = relationship("Organization")
    role: Mapped["Role"] = relationship("Role")


class Department(Base, TimestampMixin):
    """Organizational department with an assigned manager and optional scoped security guardrails."""

    __tablename__ = "departments"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_org_department_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    manager_user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True
    )
    restricted_tools: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    allowed_destinations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    approval_required_actions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    max_spend_usd: Mapped[float] = mapped_column(Float, nullable=False, default=1000.0)


class Team(Base, TimestampMixin):
    """Sub-department team with a configurable team lead."""

    __tablename__ = "teams"
    __table_args__ = (
        UniqueConstraint("department_id", "name", name="uq_dept_team_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=False, index=True
    )
    department_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("departments.id"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    lead_user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True
    )


class EmployeeInvitation(Base, TimestampMixin):
    """Pending enterprise employee onboarding invitation with hashed one-time token."""

    __tablename__ = "employee_invitations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=False, index=True
    )
    department_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("departments.id"), nullable=True
    )
    team_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("teams.id"), nullable=True
    )
    role_id: Mapped[str] = mapped_column(String(36), ForeignKey("roles.id"), nullable=False)
    manager_user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True
    )
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    job_title: Mapped[str] = mapped_column(String(120), nullable=False, default="Employee")
    invite_token_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="PENDING", index=True
    )  # PENDING | ACCEPTED | CANCELLED | EXPIRED
    invited_by_user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AgentCommunicationRule(Base, TimestampMixin):
    """Explicit multi-agent authorization rule controlling source->target agent delegation."""

    __tablename__ = "agent_communication_rules"
    __table_args__ = (
        UniqueConstraint("source_agent_id", "target_agent_id", name="uq_source_target_agent"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    source_agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("external_agents.id"), nullable=False, index=True
    )
    target_agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("external_agents.id"), nullable=False, index=True
    )
    allowed_operations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    require_provenance_preserve: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_allowed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class OutboxNotification(Base, TimestampMixin):
    """Audited multi-channel notification log (In-App, SMTP Email, Slack, Teams) with safe dashboard links only."""

    __tablename__ = "outbox_notifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    recipient_user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True
    )
    recipient_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    channel: Mapped[str] = mapped_column(
        String(24), nullable=False, default="IN_APP", index=True
    )  # IN_APP | EMAIL | SLACK | TEAMS
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    body_preview: Mapped[str] = mapped_column(Text, nullable=False)
    dashboard_link: Mapped[str] = mapped_column(String(500), nullable=False, default="/approvals")
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="DELIVERED_IN_APP", index=True
    )  # DELIVERED_IN_APP | SENT_SMTP | LOGGED_NO_SMTP | WEBHOOK_SENT | FAILED
    related_approval_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("approval_requests.id"), nullable=True, index=True
    )
    is_read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
