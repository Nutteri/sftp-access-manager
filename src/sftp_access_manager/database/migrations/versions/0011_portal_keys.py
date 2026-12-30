"""Per-entitlement encrypted pickup and key lifetime."""
from importlib import import_module

from alembic import op
import sqlalchemy as sa

revision = "0011_portal_keys"
down_revision = "0010_entitlements"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table("portal_credentials",
        sa.Column("key_id", sa.String(), sa.ForeignKey("inbound_authorized_keys.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("root_id", sa.String(), sa.ForeignKey("managed_sftp_roots.id"), nullable=False, index=True),
        sa.Column("host", sa.String(253), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("job_id", sa.String(), sa.ForeignKey("jobs.id"), nullable=False),
        sa.Column("removal_job_id", sa.String(), sa.ForeignKey("jobs.id")),
        sa.Column("sealed", sa.LargeBinary()),
        sa.Column("issued_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False, index=True),
        sa.Column("downloaded_at", sa.DateTime()),
        sa.Column("revoked_at", sa.DateTime()))
    if op.get_context().dialect.name == "postgresql":
        policy = import_module("sftp_access_manager.database.migrations.versions.0005_postgresql_schema_privileges")
        runtime = policy.quote_identifier(policy.postgresql_role_config().runtime_role)
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON portal_credentials TO {runtime}")


def downgrade() -> None:
    if not op.get_context().as_sql and op.get_bind().scalar(sa.text("SELECT count(*) FROM portal_credentials")):
        raise RuntimeError("Cannot discard portal key ownership and expiration records")
    op.drop_table("portal_credentials")
