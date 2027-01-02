"""v6 zero-trust database security: PostgreSQL RLS, user session/recovery tables, and agent credential lifecycle.

Revision ID: g2b3c4d5e6f7
Revises: f1a2b3c4d5e6
Create Date: 2026-12-22 22:10:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "g2b3c4d5e6f7"
down_revision: Union[str, None] = "f1a2b3c4d5e6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

STRICT_RLS_TABLES = (
    "organization_memberships",
    "departments",
    "teams",
    "employee_invitations",
    "external_agents",
    "gateway_replay_nonces",
    "revoked_agent_tokens",
    "integration_connections",
    "security_events",
    "security_policies",
    "agent_sessions",
    "agent_tasks",
    "tool_calls",
    "provenance_records",
    "security_assessments",
    "approval_requests",
    "approval_decisions",
    "audit_logs",
    "attack_results",
    "security_incidents",
    "incident_notes",
    "agent_communication_rules",
    "outbox_notifications",
)

CORPUS_READ_RLS_TABLES = (
    "documents",
    "email_messages",
    "database_records",
)


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    # 1. User identity hardening: lockout, token_version, tracked sessions, password recovery
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(sa.Column("failed_login_attempts", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("last_failed_login_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("token_version", sa.Integer(), nullable=False, server_default="1"))

    op.create_table(
        "user_sessions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=True),
        sa.Column("refresh_token_hash", sa.String(length=128), nullable=False),
        sa.Column("token_family_id", sa.String(length=36), nullable=False),
        sa.Column("session_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("user_agent", sa.String(length=255), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reauth_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.String(length=120), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("refresh_token_hash", name="uq_user_sessions_refresh_hash"),
    )
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"], unique=False)
    op.create_index("ix_user_sessions_organization_id", "user_sessions", ["organization_id"], unique=False)
    op.create_index("ix_user_sessions_token_family_id", "user_sessions", ["token_family_id"], unique=False)
    op.create_index("ix_user_sessions_is_revoked", "user_sessions", ["is_revoked"], unique=False)

    op.create_table(
        "password_reset_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash", name="uq_pwd_reset_token_hash"),
    )
    op.create_index("ix_password_reset_tokens_user_id", "password_reset_tokens", ["user_id"], unique=False)

    # 2. Zero-Trust agent credential lifecycle & revocation
    with op.batch_alter_table("external_agents") as batch_op:
        batch_op.add_column(sa.Column("key_version", sa.Integer(), nullable=False, server_default="1"))
        batch_op.add_column(sa.Column("api_key_expires_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("last_rotated_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("failed_auth_count", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("last_auth_failure_at", sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        "revoked_agent_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("jti", sa.String(length=64), nullable=False),
        sa.Column("agent_id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=True),
        sa.Column("reason", sa.String(length=120), nullable=False, server_default="REVOKED"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["external_agents.id"]),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("jti", name="uq_revoked_agent_token_jti"),
    )
    op.create_index("ix_revoked_agent_tokens_agent_id", "revoked_agent_tokens", ["agent_id"], unique=False)
    op.create_index("ix_revoked_agent_tokens_organization_id", "revoked_agent_tokens", ["organization_id"], unique=False)

    # 3. Remaining child/workspace tables needing direct organization_id for PostgreSQL RLS
    for tbl in (
        "agent_tasks",
        "approval_decisions",
        "gateway_replay_nonces",
        "incident_notes",
        "email_messages",
        "database_records",
    ):
        with op.batch_alter_table(tbl) as batch_op:
            batch_op.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
            batch_op.create_index(f"ix_{tbl}_organization_id", ["organization_id"], unique=False)
            batch_op.create_foreign_key(
                f"fk_{tbl}_organization_id", "organizations", ["organization_id"], ["id"]
            )

    # Backfill organization_id from parent tables where present
    op.execute(
        sa.text(
            "UPDATE agent_tasks SET organization_id = ("
            "SELECT organization_id FROM agent_sessions WHERE agent_sessions.id = agent_tasks.session_id"
            ") WHERE organization_id IS NULL"
        )
    )
    op.execute(
        sa.text(
            "UPDATE approval_decisions SET organization_id = ("
            "SELECT organization_id FROM approval_requests WHERE approval_requests.id = approval_decisions.approval_request_id"
            ") WHERE organization_id IS NULL"
        )
    )
    op.execute(
        sa.text(
            "UPDATE gateway_replay_nonces SET organization_id = ("
            "SELECT organization_id FROM external_agents WHERE external_agents.id = gateway_replay_nonces.agent_id"
            ") WHERE organization_id IS NULL"
        )
    )
    op.execute(
        sa.text(
            "UPDATE incident_notes SET organization_id = ("
            "SELECT organization_id FROM security_incidents WHERE security_incidents.id = incident_notes.incident_id"
            ") WHERE organization_id IS NULL"
        )
    )

    # 4. PostgreSQL Row-Level Security (RLS) policies + non-bypass application role
    if is_pg:
        op.execute(
            sa.text(
                """
                DO $$
                BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_app') THEN
                        CREATE ROLE agentshield_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS NOLOGIN;
                    ELSE
                        ALTER ROLE agentshield_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
                    END IF;
                END
                $$;
                """
            )
        )
        op.execute(sa.text("GRANT USAGE ON SCHEMA public TO agentshield_app"))
        op.execute(sa.text("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO agentshield_app"))
        op.execute(sa.text("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO agentshield_app"))
        op.execute(
            sa.text(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
                "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO agentshield_app"
            )
        )

        strict_expr = (
            "(current_setting('app.bypass_rls', true) = 'true' "
            "OR (NULLIF(current_setting('app.current_org_id', true), '') IS NOT NULL "
            "AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')))"
        )
        for tbl in STRICT_RLS_TABLES:
            op.execute(sa.text(f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY"))
            op.execute(sa.text(f"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY"))
            op.execute(sa.text(f"DROP POLICY IF EXISTS tenant_isolation_policy ON {tbl}"))
            op.execute(
                sa.text(
                    f"CREATE POLICY tenant_isolation_policy ON {tbl} "
                    f"AS PERMISSIVE FOR ALL USING {strict_expr} WITH CHECK {strict_expr}"
                )
            )

        corpus_read_expr = (
            "(current_setting('app.bypass_rls', true) = 'true' "
            "OR (NULLIF(current_setting('app.current_org_id', true), '') IS NOT NULL "
            "AND (organization_id = NULLIF(current_setting('app.current_org_id', true), '') "
            "OR organization_id IS NULL)))"
        )
        for tbl in CORPUS_READ_RLS_TABLES:
            op.execute(sa.text(f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY"))
            op.execute(sa.text(f"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY"))
            for pol in (
                "tenant_corpus_select_policy",
                "tenant_corpus_insert_policy",
                "tenant_corpus_update_policy",
                "tenant_corpus_delete_policy",
            ):
                op.execute(sa.text(f"DROP POLICY IF EXISTS {pol} ON {tbl}"))
            op.execute(
                sa.text(
                    f"CREATE POLICY tenant_corpus_select_policy ON {tbl} "
                    f"AS PERMISSIVE FOR SELECT USING {corpus_read_expr}"
                )
            )
            op.execute(
                sa.text(
                    f"CREATE POLICY tenant_corpus_insert_policy ON {tbl} "
                    f"AS PERMISSIVE FOR INSERT WITH CHECK {strict_expr}"
                )
            )
            op.execute(
                sa.text(
                    f"CREATE POLICY tenant_corpus_update_policy ON {tbl} "
                    f"AS PERMISSIVE FOR UPDATE USING {strict_expr} WITH CHECK {strict_expr}"
                )
            )
            op.execute(
                sa.text(
                    f"CREATE POLICY tenant_corpus_delete_policy ON {tbl} "
                    f"AS PERMISSIVE FOR DELETE USING {strict_expr}"
                )
            )


def downgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    if is_pg:
        for tbl in CORPUS_READ_RLS_TABLES:
            for pol in (
                "tenant_corpus_select_policy",
                "tenant_corpus_insert_policy",
                "tenant_corpus_update_policy",
                "tenant_corpus_delete_policy",
            ):
                op.execute(sa.text(f"DROP POLICY IF EXISTS {pol} ON {tbl}"))
            op.execute(sa.text(f"ALTER TABLE {tbl} NO FORCE ROW LEVEL SECURITY"))
            op.execute(sa.text(f"ALTER TABLE {tbl} DISABLE ROW LEVEL SECURITY"))

        for tbl in STRICT_RLS_TABLES:
            op.execute(sa.text(f"DROP POLICY IF EXISTS tenant_isolation_policy ON {tbl}"))
            op.execute(sa.text(f"ALTER TABLE {tbl} NO FORCE ROW LEVEL SECURITY"))
            op.execute(sa.text(f"ALTER TABLE {tbl} DISABLE ROW LEVEL SECURITY"))

    for tbl in (
        "database_records",
        "email_messages",
        "incident_notes",
        "gateway_replay_nonces",
        "approval_decisions",
        "agent_tasks",
    ):
        with op.batch_alter_table(tbl) as batch_op:
            batch_op.drop_constraint(f"fk_{tbl}_organization_id", type_="foreignkey")
            batch_op.drop_index(f"ix_{tbl}_organization_id")
            batch_op.drop_column("organization_id")

    op.drop_table("revoked_agent_tokens")
    with op.batch_alter_table("external_agents") as batch_op:
        batch_op.drop_column("last_auth_failure_at")
        batch_op.drop_column("failed_auth_count")
        batch_op.drop_column("last_rotated_at")
        batch_op.drop_column("api_key_expires_at")
        batch_op.drop_column("key_version")

    op.drop_table("password_reset_tokens")
    op.drop_table("user_sessions")
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("token_version")
        batch_op.drop_column("last_failed_login_at")
        batch_op.drop_column("locked_until")
        batch_op.drop_column("failed_login_attempts")
