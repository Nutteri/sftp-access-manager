"""Retain retired folder identities without touching Linux paths."""
from alembic import op
import sqlalchemy as sa

revision = "0014_folder_lifecycle"
down_revision = "0013_role_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("folders", sa.Column("enabled", sa.Boolean, nullable=False, server_default=sa.true()))
    op.add_column("folders", sa.Column("retired", sa.Boolean, nullable=False, server_default=sa.false()))
    op.add_column("folders", sa.Column("retirement_job_id", sa.String(64)))


def downgrade() -> None:
    if op.get_context().as_sql or op.get_bind().scalar(sa.text(
        "SELECT count(*) FROM folders WHERE NOT enabled OR retired OR retirement_job_id IS NOT NULL"
    )):
        raise RuntimeError("Cannot discard folder lifecycle evidence")
    for name in ("retirement_job_id", "retired", "enabled"):
        op.drop_column("folders", name)
