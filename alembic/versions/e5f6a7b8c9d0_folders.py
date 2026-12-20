"""document folders

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-12-19 00:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "e5f6a7b8c9d0"
down_revision: str | None = "d4e5f6a7b8c9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "folders",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("name_lower", sa.String(length=200), nullable=False),
        sa.Column("classification", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "classification BETWEEN 1 AND 5", name="ck_folders_classification_range"
        ),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("owner_id", "name_lower", name="uq_folders_owner_name_lower"),
    )
    op.create_index("ix_folders_owner_id", "folders", ["owner_id"])
    # batch_alter_table is required on SQLite for adding the FK constraint.
    with op.batch_alter_table("documents") as batch_op:
        batch_op.add_column(sa.Column("folder_id", sa.Uuid(), nullable=True))
        batch_op.create_index("ix_documents_folder_id", ["folder_id"])
        batch_op.create_foreign_key(
            "fk_documents_folder_id",
            "folders",
            ["folder_id"],
            ["id"],
            ondelete="RESTRICT",
        )


def downgrade() -> None:
    with op.batch_alter_table("documents") as batch_op:
        batch_op.drop_constraint("fk_documents_folder_id", type_="foreignkey")
        batch_op.drop_index("ix_documents_folder_id")
        batch_op.drop_column("folder_id")
    op.drop_index("ix_folders_owner_id", table_name="folders")
    op.drop_table("folders")
