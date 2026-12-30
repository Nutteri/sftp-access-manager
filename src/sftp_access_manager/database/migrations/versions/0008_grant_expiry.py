"""Persist grant expiration schedules without changing existing access."""
from alembic import op
import sqlalchemy as sa

revision = "0008_grant_expiry"
down_revision = "0007_grant_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("permission_grants", sa.Column("expires_at", sa.DateTime(timezone=True)))
    op.add_column("permission_grants", sa.Column("scheduled_by", sa.String(255)))
    op.add_column("permission_grants", sa.Column("schedule_reason", sa.String(512)))
    op.create_index("ix_grant_expiry", "permission_grants", ["enabled", "expires_at"])


def downgrade() -> None:
    if not op.get_context().as_sql and op.get_bind().scalar(
        sa.text("SELECT EXISTS (SELECT 1 FROM permission_grants WHERE enabled AND expires_at IS NOT NULL)")
    ):
        raise RuntimeError("Resolve scheduled grants before downgrade to prevent reactivation")
    op.drop_index("ix_grant_expiry", table_name="permission_grants")
    for name in ("schedule_reason", "scheduled_by", "expires_at"):
        op.drop_column("permission_grants", name)
