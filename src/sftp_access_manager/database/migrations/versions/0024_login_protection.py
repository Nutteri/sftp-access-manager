"""Bound login state and aggregate routine denials without changing audit grants."""
from alembic import op
import sqlalchemy as sa
from sftp_access_manager.database.types import json_document_type

revision = "0024_login_protection"
down_revision = "0023_directory_identity"


def upgrade() -> None:
    op.add_column("password_credentials", sa.Column("login_guard", json_document_type(),
                  nullable=False, server_default="{}"))
    op.create_table("login_denials", sa.Column("plane", sa.String(16), primary_key=True),
        sa.Column("first_at", sa.DateTime(), nullable=False), sa.Column("last_at", sa.DateTime(), nullable=False),
        *(sa.Column(name, sa.BigInteger(), nullable=False) for name in ("invalid", "restricted", "capacity")))
    if op.get_context().dialect.name == "postgresql":
        op.execute("""DO $$ BEGIN
          IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'sftpm_api') THEN
            GRANT SELECT, INSERT, UPDATE ON login_denials TO sftpm_api;
          END IF;
        END $$""")


def downgrade() -> None:
    if op.get_context().as_sql or op.get_bind().scalar(sa.text(
            "SELECT count(*) FROM login_denials")) or op.get_bind().scalar(sa.text(
            "SELECT count(*) FROM password_credentials WHERE CAST(login_guard AS text) <> '{}'")):
        raise RuntimeError("Preserve denial evidence and retire active login protection before downgrade")
    op.drop_table("login_denials")
    op.drop_column("password_credentials", "login_guard")
