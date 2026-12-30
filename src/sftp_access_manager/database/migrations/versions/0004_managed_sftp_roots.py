"""Add managed SFTP root folder links for desired users.

Revision ID: 0004_managed_sftp_roots
Revises: 0003_administrative_rbac
Create Date: 2026-06-02
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0004_managed_sftp_roots"
down_revision = "0003_administrative_rbac"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(sa.Column("sftp_root_folder_id", sa.String(), nullable=True))
        batch_op.create_foreign_key(
            op.f("fk_users_sftp_root_folder_id_folders"),
            "folders",
            ["sftp_root_folder_id"],
            ["id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_constraint(op.f("fk_users_sftp_root_folder_id_folders"), type_="foreignkey")
        batch_op.drop_column("sftp_root_folder_id")
