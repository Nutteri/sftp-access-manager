"""Managed account details, suspension, expiry and reusable lifecycle requests."""

from alembic import op
import sqlalchemy as sa

revision = "0006_user_lifecycle"
down_revision = "0005_postgres_schema_privs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for name, length in (("description", 1024), ("owner", 255), ("contact_email", 254)):
        op.add_column("users", sa.Column(name, sa.String(length)))
    op.add_column("users", sa.Column("expires_on", sa.Date()))
    op.add_column("users", sa.Column("suspended", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("job_actions", sa.Column("lifecycle_closed", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("job_actions", "lifecycle_closed")
    for name in ("suspended", "expires_on", "contact_email", "owner", "description"):
        op.drop_column("users", name)
