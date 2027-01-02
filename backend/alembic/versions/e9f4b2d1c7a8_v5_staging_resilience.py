"""v5 staging resilience: daily agent budget reset tracking and monotonic audit chain sequence.

Revision ID: e9f4b2d1c7a8
Revises: d8f3a1c2e9b0
Create Date: 2026-12-21 18:40:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "e9f4b2d1c7a8"
down_revision: Union[str, None] = "d8f3a1c2e9b0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("external_agents") as batch_op:
        batch_op.add_column(sa.Column("budget_reset_date", sa.String(length=10), nullable=True))

    with op.batch_alter_table("audit_logs") as batch_op:
        batch_op.add_column(sa.Column("chain_seq", sa.Integer(), nullable=True))
        batch_op.create_index("ix_audit_logs_chain_seq", ["chain_seq"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("audit_logs") as batch_op:
        batch_op.drop_index("ix_audit_logs_chain_seq")
        batch_op.drop_column("chain_seq")

    with op.batch_alter_table("external_agents") as batch_op:
        batch_op.drop_column("budget_reset_date")
