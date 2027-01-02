"""v8 universal integration architecture: ai_platform_connections table and PostgreSQL RLS.

Revision ID: h3c4d5e6f7a8
Revises: g2b3c4d5e6f7
Create Date: 2026-12-31 19:20:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "h3c4d5e6f7a8"
down_revision: Union[str, None] = "g2b3c4d5e6f7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    op.create_table(
        "ai_platform_connections",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=True),
        sa.Column("owner_user_id", sa.String(length=36), nullable=False),
        sa.Column("agent_id", sa.String(length=36), nullable=False),
        sa.Column("platform_slug", sa.String(length=48), nullable=False),
        sa.Column("platform_name", sa.String(length=120), nullable=False),
        sa.Column("display_name", sa.String(length=140), nullable=False),
        sa.Column("connection_method", sa.String(length=48), nullable=False),
        sa.Column("support_tier", sa.String(length=32), nullable=False),
        sa.Column("auth_mode", sa.String(length=40), nullable=False),
        sa.Column("allowed_tools", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="PENDING_TEST"),
        sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_test_ok", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("last_test_summary", sa.Text(), nullable=True),
        sa.Column("last_activity_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("config_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["agent_id"], ["external_agents.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_platform_connections_organization_id", "ai_platform_connections", ["organization_id"])
    op.create_index("ix_ai_platform_connections_owner_user_id", "ai_platform_connections", ["owner_user_id"])
    op.create_index("ix_ai_platform_connections_agent_id", "ai_platform_connections", ["agent_id"])
    op.create_index("ix_ai_platform_connections_platform_slug", "ai_platform_connections", ["platform_slug"])
    op.create_index("ix_ai_platform_connections_status", "ai_platform_connections", ["status"])

    if is_pg:
        op.execute(sa.text("GRANT SELECT, INSERT, UPDATE, DELETE ON ai_platform_connections TO agentshield_app"))
        strict_expr = (
            "(current_setting('app.bypass_rls', true) = 'true' "
            "OR (NULLIF(current_setting('app.current_org_id', true), '') IS NOT NULL "
            "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')))"
        )
        op.execute(sa.text("ALTER TABLE ai_platform_connections ENABLE ROW LEVEL SECURITY"))
        op.execute(sa.text("ALTER TABLE ai_platform_connections FORCE ROW LEVEL SECURITY"))
        op.execute(sa.text("DROP POLICY IF EXISTS tenant_isolation_policy ON ai_platform_connections"))
        op.execute(
            sa.text(
                f"CREATE POLICY tenant_isolation_policy ON ai_platform_connections "
                f"AS PERMISSIVE FOR ALL USING {strict_expr} WITH CHECK {strict_expr}"
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(sa.text("DROP POLICY IF EXISTS tenant_isolation_policy ON ai_platform_connections"))
        op.execute(sa.text("ALTER TABLE ai_platform_connections NO FORCE ROW LEVEL SECURITY"))
        op.execute(sa.text("ALTER TABLE ai_platform_connections DISABLE ROW LEVEL SECURITY"))
    op.drop_table("ai_platform_connections")
