"""document blobs: vault storage in database

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-12-23 00:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "f6a7b8c9d0e1"
down_revision: str | None = "e5f6a7b8c9d0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "document_blobs",
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("key_id", sa.String(length=64), nullable=True),
        sa.Column("key_version", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("content_sha256"),
    )
    # batch_alter_table is required on SQLite for dropping a column and adding
    # the FK. NOT VALID on Postgres: existing versions have no blob rows until
    # `migrate-blobs` runs, so retroactive validation is deferred to it.
    with op.batch_alter_table("document_versions") as batch_op:
        batch_op.drop_column("blob_path")
        batch_op.create_index("ix_document_versions_content_sha256", ["content_sha256"])
        batch_op.create_foreign_key(
            "fk_document_versions_content_sha256",
            "document_blobs",
            ["content_sha256"],
            ["content_sha256"],
            ondelete="NO ACTION",
            postgresql_not_valid=True,
        )


def downgrade() -> None:
    with op.batch_alter_table("document_versions") as batch_op:
        batch_op.drop_constraint("fk_document_versions_content_sha256", type_="foreignkey")
        batch_op.drop_index("ix_document_versions_content_sha256")
        batch_op.add_column(
            sa.Column(
                "blob_path",
                sa.String(length=1024),
                nullable=False,
                server_default="",
            )
        )
        batch_op.alter_column("blob_path", server_default=None)
    op.drop_table("document_blobs")
