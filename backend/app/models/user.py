"""User and Role ORM models."""

from typing import List, Optional

from sqlalchemy import Boolean, ForeignKey, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, generate_uuid


class Role(Base, TimestampMixin):
    """Authorization role defining default tool and administrative permissions."""

    __tablename__ = "roles"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    name: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    permissions: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    users: Mapped[List["User"]] = relationship("User", back_populates="role")


class User(Base, TimestampMixin):
    """Application user authenticated via JWT and bcrypt password hash."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    role_id: Mapped[str] = mapped_column(String(36), ForeignKey("roles.id"), nullable=False, index=True)
    department: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    department_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("departments.id"), nullable=True, index=True
    )
    team_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("teams.id"), nullable=True, index=True
    )
    manager_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True
    )
    job_title: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    user_permissions: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    role: Mapped["Role"] = relationship("Role", back_populates="users")
    agent_sessions: Mapped[List["AgentSession"]] = relationship(
        "AgentSession", back_populates="user"
    )

    @property
    def active_organization_id(self) -> Optional[str]:
        """Return request-validated active tenant organization ID."""
        override = getattr(self, "_active_org_id", None)
        return override if override is not None else self.organization_id

    @property
    def active_role_name(self) -> str:
        """Return role name scoped to the active tenant membership when available."""
        membership = getattr(self, "_active_membership", None)
        if membership is not None and membership.role is not None:
            return membership.role.name
        return self.role.name if self.role else "viewer"

    @property
    def active_department_id(self) -> Optional[str]:
        membership = getattr(self, "_active_membership", None)
        if membership is not None:
            return membership.department_id
        return self.department_id

    @property
    def active_manager_id(self) -> Optional[str]:
        membership = getattr(self, "_active_membership", None)
        if membership is not None:
            return membership.manager_id
        return self.manager_id

    @property
    def effective_permissions(self) -> dict:
        """Merge role default permissions with per-employee granular overrides for active tenant."""
        membership = getattr(self, "_active_membership", None)
        if membership is not None:
            base = dict((membership.role.permissions if membership.role else {}) or {})
            base.update(membership.user_permissions or {})
            return base
        base = dict((self.role.permissions if self.role else {}) or {})
        overrides = self.user_permissions or {}
        base.update(overrides)
        return base
