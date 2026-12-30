"""Bounded observation cache, separate from desired state."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0019_health"
down_revision = "0018_resource_ownership"


def upgrade() -> None:
    op.create_table("health_snapshots",
        sa.Column("root_id", sa.String(), sa.ForeignKey("managed_sftp_roots.id"), primary_key=True),
        sa.Column("evidence", sa.JSON().with_variant(JSONB(), "postgresql"), nullable=False))


def downgrade() -> None:
    op.drop_table("health_snapshots")
