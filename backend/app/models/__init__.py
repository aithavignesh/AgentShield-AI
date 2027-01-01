"""Aggregate ORM exports for SQLAlchemy metadata and Alembic autogenerate."""

from app.database.base import Base
from app.models.agent import AgentSession, AgentTask, ToolCall
from app.models.approval import ApprovalDecision, ApprovalRequest
from app.models.attack import AttackResult, AttackScenario
from app.models.audit import AuditLog, ModelConfiguration
from app.models.gateway_v2 import (
    AIPlatformConnection,
    ExternalAgent,
    GatewayReplayNonce,
    IntegrationConnection,
    RevokedAgentToken,
    SecurityEvent,
)
from app.models.organization import (
    AgentCommunicationRule,
    Department,
    EmployeeInvitation,
    Organization,
    OrganizationMembership,
    OutboxNotification,
    Team,
)
from app.models.security import ProvenanceRecord, SecurityAssessment, SecurityPolicy
from app.models.user import PasswordResetToken, Role, User, UserSession
from app.models.v3 import IncidentNote, NotificationPreference, SecurityIncident
from app.models.workspace_data import DatabaseRecord, Document, EmailMessage

__all__ = [
    "Base",
    "Organization",
    "OrganizationMembership",
    "Department",
    "Team",
    "EmployeeInvitation",
    "AgentCommunicationRule",
    "OutboxNotification",
    "Role",
    "User",
    "UserSession",
    "PasswordResetToken",
    "Document",
    "EmailMessage",
    "DatabaseRecord",
    "AgentSession",
    "AgentTask",
    "ToolCall",
    "ProvenanceRecord",
    "SecurityPolicy",
    "SecurityAssessment",
    "ApprovalRequest",
    "ApprovalDecision",
    "AttackScenario",
    "AttackResult",
    "AuditLog",
    "ModelConfiguration",
    "AIPlatformConnection",
    "ExternalAgent",
    "GatewayReplayNonce",
    "IntegrationConnection",
    "RevokedAgentToken",
    "SecurityEvent",
    "SecurityIncident",
    "IncidentNote",
    "NotificationPreference",
]
