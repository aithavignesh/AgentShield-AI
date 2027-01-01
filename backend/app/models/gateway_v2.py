"""AgentShield AI 2.0 ORM models: ExternalAgent, GatewayReplayNonce, IntegrationConnection, SecurityEvent."""

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, generate_uuid


class ExternalAgent(Base, TimestampMixin):
    """Registered external AI agent authenticated via hashed API credentials."""

    __tablename__ = "external_agents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    agent_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    owner_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True
    )
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    department_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("departments.id"), nullable=True, index=True
    )
    parent_agent_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("external_agents.id"), nullable=True, index=True
    )
    registered_tools: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    allowed_operations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    policy_config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    api_key_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    api_key_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    api_key_expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_rotated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    failed_auth_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_auth_failure_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="ACTIVE", index=True
    )  # ACTIVE | REVOKED | SUSPENDED
    execution_state: Mapped[str] = mapped_column(
        String(32), nullable=False, default="ACTIVE", index=True
    )  # ACTIVE | ACTION_BLOCKED | WAITING_FOR_APPROVAL | SUSPENDED | REVOKED | COMPLETED
    trust_tier: Mapped[str] = mapped_column(
        String(24), nullable=False, default="STANDARD"
    )  # RESTRICTED | STANDARD | PRIVILEGED
    can_delegate: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    rate_limit_per_minute: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    daily_tool_call_budget: Mapped[int] = mapped_column(Integer, nullable=False, default=500)
    calls_today: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_spending_usd: Mapped[float] = mapped_column(Float, nullable=False, default=100.0)
    spent_usd_today: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    budget_reset_date: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    consecutive_blocks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_consecutive_blocks: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    suspended_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    last_activity_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class GatewayReplayNonce(Base, TimestampMixin):
    """Replay protection and idempotency tracking for v2 gateway tool-call requests."""

    __tablename__ = "gateway_replay_nonces"
    __table_args__ = (
        UniqueConstraint("agent_id", "request_id", name="uq_agent_request_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("external_agents.id"), nullable=False, index=True
    )
    request_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    idempotency_key: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    response_snapshot: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class IntegrationConnection(Base, TimestampMixin):
    """Configured external service connector (Gmail, Google Drive, Web Content, Custom API)."""

    __tablename__ = "integration_connections"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True
    )
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    provider: Mapped[str] = mapped_column(
        String(40), nullable=False, index=True
    )  # gmail | google_drive | web_content | custom_api
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="DISCONNECTED", index=True
    )  # CONNECTED | DISCONNECTED | OAUTH_REQUIRED | ERROR
    scopes: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    encrypted_credentials: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    config_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    last_synced_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class SecurityEvent(Base, TimestampMixin):
    """Real-time security monitoring events (Content Monitoring vs Runtime Action Protection)."""

    __tablename__ = "security_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    event_category: Mapped[str] = mapped_column(
        String(50), nullable=False, index=True
    )  # CONTENT_MONITORING | RUNTIME_ACTION_PROTECTION | THREAT_ALERT | AGENT_LIFECYCLE | CONNECTOR_SYNC
    event_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(
        String(20), nullable=False, default="INFO", index=True
    )  # INFO | LOW | MEDIUM | HIGH | CRITICAL
    agent_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("external_agents.id"), nullable=True, index=True
    )
    source_type: Mapped[str] = mapped_column(String(60), nullable=False, default="GATEWAY")
    action_code: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    decision: Mapped[Optional[str]] = mapped_column(String(30), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class RevokedAgentToken(Base, TimestampMixin):
    """Explicit revocation registry for short-lived agent authentication tokens."""

    __tablename__ = "revoked_agent_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    jti: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("external_agents.id"), nullable=False, index=True
    )
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    reason: Mapped[str] = mapped_column(String(120), nullable=False, default="REVOKED")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AIPlatformConnection(Base, TimestampMixin):
    """Tenant-scoped external AI platform/tool binding mapped to a gateway-enforced ExternalAgent."""

    __tablename__ = "ai_platform_connections"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    owner_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False, index=True
    )
    agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("external_agents.id"), nullable=False, index=True
    )
    platform_slug: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    platform_name: Mapped[str] = mapped_column(String(120), nullable=False)
    display_name: Mapped[str] = mapped_column(String(140), nullable=False)
    connection_method: Mapped[str] = mapped_column(
        String(48), nullable=False, default="mcp_streamable_http"
    )  # mcp_streamable_http | openapi_action | function_calling | sdk_adapter | rest_api
    support_tier: Mapped[str] = mapped_column(
        String(32), nullable=False, default="VERIFIED_PROTOCOL"
    )  # VERIFIED_PROTOCOL | PARTIAL_LOCAL | EXPERIMENTAL | PUBLIC_HTTPS_REQUIRED
    auth_mode: Mapped[str] = mapped_column(
        String(40), nullable=False, default="agent_api_key_bearer"
    )  # agent_api_key_bearer | short_lived_jwt | hmac_signed | oauth_dcr_metadata
    allowed_tools: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="PENDING_TEST", index=True
    )  # PENDING_TEST | CONNECTED | TEST_FAILED | DISCONNECTED | REVOKED
    last_tested_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_test_ok: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_test_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    last_activity_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    config_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
