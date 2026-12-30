"""Two-stage permission grant retirement."""
from alembic import op
import sqlalchemy as sa

revision = "0007_grant_lifecycle"
down_revision = "0006_user_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("permission_grants", sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.add_column("permission_grants", sa.Column("disabled_at", sa.DateTime(timezone=True)))
    op.add_column("permission_grants", sa.Column("disabled_by", sa.String(255)))
    op.add_column("permission_grants", sa.Column("disable_reason", sa.String(512)))


def downgrade() -> None:
    if not op.get_context().as_sql and op.get_bind().scalar(
        sa.text("SELECT EXISTS (SELECT 1 FROM permission_grants WHERE NOT enabled)")
    ):
        raise RuntimeError("Resolve disabled grants before downgrade to prevent reactivation")
    for name in ("disable_reason", "disabled_by", "disabled_at", "enabled"):
        op.drop_column("permission_grants", name)
