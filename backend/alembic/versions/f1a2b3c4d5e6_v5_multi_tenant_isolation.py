"""v5 multi-tenant enterprise isolation: OrganizationMembership and per-tenant resource scoping.

Revision ID: f1a2b3c4d5e6
Revises: e9f4b2d1c7a8
Create Date: 2026-12-22 21:40:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "f1a2b3c4d5e6"
down_revision: Union[str, None] = "e9f4b2d1c7a8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "organization_memberships",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("role_id", sa.String(length=36), nullable=False),
        sa.Column("department_id", sa.String(length=36), nullable=True),
        sa.Column("team_id", sa.String(length=36), nullable=True),
        sa.Column("manager_id", sa.String(length=36), nullable=True),
        sa.Column("job_title", sa.String(length=120), nullable=True),
        sa.Column("user_permissions", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["role_id"], ["roles.id"]),
        sa.ForeignKeyConstraint(["department_id"], ["departments.id"]),
        sa.ForeignKeyConstraint(["team_id"], ["teams.id"]),
        sa.ForeignKeyConstraint(["manager_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "user_id", name="uq_org_membership_user"),
    )
    op.create_index(
        "ix_organization_memberships_organization_id",
        "organization_memberships",
        ["organization_id"],
        unique=False,
    )
    op.create_index(
        "ix_organization_memberships_user_id",
        "organization_memberships",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_organization_memberships_role_id",
        "organization_memberships",
        ["role_id"],
        unique=False,
    )
    op.create_index(
        "ix_organization_memberships_department_id",
        "organization_memberships",
        ["department_id"],
        unique=False,
    )
    op.create_index(
        "ix_organization_memberships_is_active",
        "organization_memberships",
        ["is_active"],
        unique=False,
    )

    tenant_tables = (
        "agent_sessions",
        "provenance_records",
        "security_assessments",
        "integration_connections",
        "security_events",
        "security_incidents",
        "attack_results",
    )
    for tbl in tenant_tables:
        with op.batch_alter_table(tbl) as batch_op:
            batch_op.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
            batch_op.create_index(f"ix_{tbl}_organization_id", ["organization_id"], unique=False)
            batch_op.create_foreign_key(
                f"fk_{tbl}_organization_id", "organizations", ["organization_id"], ["id"]
            )

    with op.batch_alter_table("documents") as batch_op:
        batch_op.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
        batch_op.create_index("ix_documents_organization_id", ["organization_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_documents_organization_id", "organizations", ["organization_id"], ["id"]
        )
        batch_op.drop_index("ix_documents_filename")
        batch_op.create_index("ix_documents_filename", ["filename"], unique=False)
        batch_op.create_unique_constraint("uq_doc_org_filename", ["organization_id", "filename"])

    with op.batch_alter_table("security_policies") as batch_op:
        batch_op.drop_index("ix_security_policies_name")
        batch_op.create_index("ix_security_policies_name", ["name"], unique=False)
        batch_op.create_unique_constraint("uq_policy_org_name", ["organization_id", "name"])


def downgrade() -> None:
    with op.batch_alter_table("security_policies") as batch_op:
        batch_op.drop_constraint("uq_policy_org_name", type_="unique")
        batch_op.drop_index("ix_security_policies_name")
        batch_op.create_index("ix_security_policies_name", ["name"], unique=True)

    with op.batch_alter_table("documents") as batch_op:
        batch_op.drop_constraint("uq_doc_org_filename", type_="unique")
        batch_op.drop_index("ix_documents_filename")
        batch_op.create_index("ix_documents_filename", ["filename"], unique=True)
        batch_op.drop_constraint("fk_documents_organization_id", type_="foreignkey")
        batch_op.drop_index("ix_documents_organization_id")
        batch_op.drop_column("organization_id")

    tenant_tables = (
        "attack_results",
        "security_incidents",
        "security_events",
        "integration_connections",
        "security_assessments",
        "provenance_records",
        "agent_sessions",
    )
    for tbl in tenant_tables:
        with op.batch_alter_table(tbl) as batch_op:
            batch_op.drop_constraint(f"fk_{tbl}_organization_id", type_="foreignkey")
            batch_op.drop_index(f"ix_{tbl}_organization_id")
            batch_op.drop_column("organization_id")

    op.drop_table("organization_memberships")
