"""Durable per-root worker ownership and progress."""
from alembic import op
import sqlalchemy as sa

revision = "0012_worker_slots"
down_revision = "0011_portal_keys"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Paths and verification messages can exceed the old identifier limits.
    if op.get_context().dialect.name == "postgresql":
        with op.batch_alter_table("audit_events") as batch:
            batch.alter_column("target_id", existing_type=sa.String(64), type_=sa.Text())
            batch.alter_column("message", existing_type=sa.String(1024), type_=sa.Text())
    op.create_table(
        "worker_slots",
        sa.Column("root_id", sa.String(), sa.ForeignKey("managed_sftp_roots.id"), primary_key=True),
        sa.Column("instance", sa.String(36), nullable=False),
        sa.Column("heartbeat_at", sa.DateTime(), nullable=False),
        sa.Column("state", sa.String(24), nullable=False),
        sa.Column("token", sa.String(36)),
        sa.Column("action_id", sa.String(), sa.ForeignKey("job_actions.id")),
        sa.Column("action_hash", sa.String(64)),
        sa.Column("claimed_at", sa.DateTime()),
    )


def downgrade() -> None:
    if op.get_context().as_sql:
        raise RuntimeError("Worker downgrade requires an online claim check")
    if op.get_bind().scalar(sa.text("SELECT count(*) FROM worker_slots WHERE token IS NOT NULL")):
        raise RuntimeError("Resolve outstanding worker claims before downgrade")
    if op.get_bind().scalar(sa.text(
        "SELECT count(*) FROM audit_events WHERE length(target_id)>64 OR length(message)>1024"
    )):
        raise RuntimeError("Cannot truncate existing audit records")
    if op.get_context().dialect.name == "postgresql":
        with op.batch_alter_table("audit_events") as batch:
            batch.alter_column("target_id", existing_type=sa.Text(), type_=sa.String(64))
            batch.alter_column("message", existing_type=sa.Text(), type_=sa.String(1024))
    op.drop_table("worker_slots")
