"""v4_enterprise_governance

Revision ID: d8f3a1c2e9b0
Revises: c4d9e8f1a2b3
Create Date: 2026-12-20 19:25:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d8f3a1c2e9b0"
down_revision: Union[str, None] = "c4d9e8f1a2b3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("domain", sa.String(length=160), nullable=False),
        sa.Column("industry", sa.String(length=100), nullable=False),
        sa.Column("settings_json", sa.JSON(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
        sa.UniqueConstraint("slug"),
    )

    op.create_table(
        "departments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("manager_user_id", sa.String(length=36), nullable=True),
        sa.Column("restricted_tools", sa.JSON(), nullable=False),
        sa.Column("allowed_destinations", sa.JSON(), nullable=False),
        sa.Column("approval_required_actions", sa.JSON(), nullable=False),
        sa.Column("max_spend_usd", sa.Float(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["manager_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "name", name="uq_org_department_name"),
    )

    op.create_table(
        "teams",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("department_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("lead_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["department_id"], ["departments.id"]),
        sa.ForeignKeyConstraint(["lead_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("department_id", "name", name="uq_dept_team_name"),
    )

    op.create_table(
        "employee_invitations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("department_id", sa.String(length=36), nullable=True),
        sa.Column("team_id", sa.String(length=36), nullable=True),
        sa.Column("role_id", sa.String(length=36), nullable=False),
        sa.Column("manager_user_id", sa.String(length=36), nullable=True),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=120), nullable=False),
        sa.Column("job_title", sa.String(length=120), nullable=False),
        sa.Column("invite_token_hash", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("invited_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["department_id"], ["departments.id"]),
        sa.ForeignKeyConstraint(["team_id"], ["teams.id"]),
        sa.ForeignKeyConstraint(["role_id"], ["roles.id"]),
        sa.ForeignKeyConstraint(["manager_user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["invited_by_user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("invite_token_hash"),
    )

    op.create_table(
        "agent_communication_rules",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=True),
        sa.Column("source_agent_id", sa.String(length=36), nullable=False),
        sa.Column("target_agent_id", sa.String(length=36), nullable=False),
        sa.Column("allowed_operations", sa.JSON(), nullable=False),
        sa.Column("require_provenance_preserve", sa.Boolean(), nullable=False),
        sa.Column("is_allowed", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["source_agent_id"], ["external_agents.id"]),
        sa.ForeignKeyConstraint(["target_agent_id"], ["external_agents.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source_agent_id", "target_agent_id", name="uq_source_target_agent"),
    )

    op.create_table(
        "outbox_notifications",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=True),
        sa.Column("recipient_user_id", sa.String(length=36), nullable=True),
        sa.Column("recipient_email", sa.String(length=255), nullable=True),
        sa.Column("channel", sa.String(length=24), nullable=False),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column("body_preview", sa.Text(), nullable=False),
        sa.Column("dashboard_link", sa.String(length=500), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("related_approval_id", sa.String(length=36), nullable=True),
        sa.Column("is_read", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["recipient_user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["related_approval_id"], ["approval_requests.id"]),
        sa.PrimaryKeyConstraint("id"),
    )

    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("department_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("team_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("manager_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("job_title", sa.String(length=120), nullable=True))
        batch.add_column(sa.Column("user_permissions", sa.JSON(), nullable=False, server_default="{}"))

    with op.batch_alter_table("security_policies") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("blocked_destinations", sa.JSON(), nullable=False, server_default="[]"))
        batch.add_column(sa.Column("absolute_blocked_operations", sa.JSON(), nullable=False, server_default="[]"))
        batch.add_column(sa.Column("dlp_redact_sensitive_args", sa.Boolean(), nullable=False, server_default=sa.true()))
        batch.add_column(sa.Column("allow_self_approval", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("approval_amount_threshold_usd", sa.Float(), nullable=False, server_default="500.0"))
        batch.add_column(sa.Column("require_multi_level_above_usd", sa.Float(), nullable=False, server_default="2500.0"))
        batch.add_column(sa.Column("allowed_hours_utc", sa.JSON(), nullable=False, server_default="{}"))
        batch.add_column(sa.Column("department_restrictions", sa.JSON(), nullable=False, server_default="{}"))

    with op.batch_alter_table("external_agents") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("department_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("parent_agent_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("execution_state", sa.String(length=32), nullable=False, server_default="ACTIVE"))
        batch.add_column(sa.Column("trust_tier", sa.String(length=24), nullable=False, server_default="STANDARD"))
        batch.add_column(sa.Column("can_delegate", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("rate_limit_per_minute", sa.Integer(), nullable=False, server_default="60"))
        batch.add_column(sa.Column("daily_tool_call_budget", sa.Integer(), nullable=False, server_default="500"))
        batch.add_column(sa.Column("calls_today", sa.Integer(), nullable=False, server_default="0"))
        batch.add_column(sa.Column("max_spending_usd", sa.Float(), nullable=False, server_default="100.0"))
        batch.add_column(sa.Column("spent_usd_today", sa.Float(), nullable=False, server_default="0.0"))
        batch.add_column(sa.Column("consecutive_blocks", sa.Integer(), nullable=False, server_default="0"))
        batch.add_column(sa.Column("max_consecutive_blocks", sa.Integer(), nullable=False, server_default="5"))
        batch.add_column(sa.Column("suspended_reason", sa.Text(), nullable=True))

    with op.batch_alter_table("approval_requests") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("department_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("assigned_approver_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("escalation_approver_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("delegated_to_user_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("approval_category", sa.String(length=50), nullable=False, server_default="POLICY_REVIEW"))
        batch.add_column(sa.Column("risk_level", sa.String(length=20), nullable=False, server_default="MEDIUM"))
        batch.add_column(sa.Column("amount_usd", sa.Float(), nullable=False, server_default="0.0"))
        batch.add_column(sa.Column("approval_level", sa.Integer(), nullable=False, server_default="1"))
        batch.add_column(sa.Column("required_levels", sa.Integer(), nullable=False, server_default="1"))
        batch.add_column(sa.Column("current_level", sa.Integer(), nullable=False, server_default="1"))
        batch.add_column(sa.Column("routing_reason", sa.Text(), nullable=False, server_default=""))
        batch.add_column(sa.Column("reminder_count", sa.Integer(), nullable=False, server_default="0"))
        batch.add_column(sa.Column("last_reminder_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("escalated_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("cancelled_by_user_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("approval_history", sa.JSON(), nullable=False, server_default="[]"))

    with op.batch_alter_table("tool_calls") as batch:
        batch.add_column(sa.Column("source_agent_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("amount_usd", sa.Float(), nullable=False, server_default="0.0"))

    with op.batch_alter_table("audit_logs") as batch:
        batch.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("prev_record_hash", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("record_hash", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_table("outbox_notifications")
    op.drop_table("agent_communication_rules")
    op.drop_table("employee_invitations")
    op.drop_table("teams")
    op.drop_table("departments")
    op.drop_table("organizations")
