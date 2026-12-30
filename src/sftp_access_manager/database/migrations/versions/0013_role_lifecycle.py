"""Reserve retired role identities and bind group ownership to a verified GID."""
from alembic import op
import sqlalchemy as sa

revision = "0013_role_lifecycle"
down_revision = "0012_worker_slots"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("roles", sa.Column("enabled", sa.Boolean, nullable=False, server_default=sa.true()))
    op.add_column("roles", sa.Column("retired", sa.Boolean, nullable=False, server_default=sa.false()))
    op.add_column("roles", sa.Column("managed_gid", sa.Integer))
    op.add_column("roles", sa.Column("delete_job_id", sa.String(64)))


def downgrade() -> None:
    if op.get_context().as_sql or op.get_bind().scalar(sa.text(
        "SELECT count(*) FROM roles WHERE NOT enabled OR retired OR managed_gid IS NOT NULL OR delete_job_id IS NOT NULL"
    )):
        raise RuntimeError("Cannot discard role lifecycle or ownership evidence")
    for name in ("delete_job_id", "managed_gid", "retired", "enabled"):
        op.drop_column("roles", name)
