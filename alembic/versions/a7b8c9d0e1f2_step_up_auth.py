"""step up auth: challenge purpose column and grant table

Revision ID: a7b8c9d0e1f2
Revises: f6a7b8c9d0e1
Create Date: 2026-12-23 00:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "a7b8c9d0e1f2"
down_revision: str | None = "f6a7b8c9d0e1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # batch_alter_table keeps SQLite working: it rebuilds the table so the
    # CHECK constraint and the new NOT NULL column land on both dialects.
    with op.batch_alter_table("mfa_challenges") as batch_op:
        batch_op.add_column(
            sa.Column("purpose", sa.String(length=16), nullable=False, server_default="login")
        )
        batch_op.create_check_constraint(
            "ck_mfa_challenges_purpose", "purpose IN ('login', 'step_up')"
        )
    op.create_table(
        "step_up_grants",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index("ix_step_up_grants_user_id", "step_up_grants", ["user_id"])
    op.create_index("ix_step_up_grants_expires_at", "step_up_grants", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_step_up_grants_expires_at", table_name="step_up_grants")
    op.drop_index("ix_step_up_grants_user_id", table_name="step_up_grants")
    op.drop_table("step_up_grants")
    with op.batch_alter_table("mfa_challenges") as batch_op:
        batch_op.drop_constraint("ck_mfa_challenges_purpose", type_="check")
        batch_op.drop_column("purpose")
