"""Keep a deployment-wide, append-only reservation for inbound key material."""
from base64 import b64decode
from hashlib import sha256
from importlib import import_module

from alembic import op
import sqlalchemy as sa

revision = "0022_key_provisioning"
down_revision = "0021_enrollment_revision"


def upgrade() -> None:
    table = op.create_table("key_reservations", sa.Column("digest", sa.LargeBinary(), primary_key=True))
    if op.get_context().dialect.name == "postgresql":
        op.execute("""INSERT INTO key_reservations (digest)
            SELECT sha256(decode((regexp_split_to_array(public_key, '[[:space:]]+'))[2], 'base64'))
            FROM inbound_authorized_keys""")
        policy = import_module("sftp_access_manager.database.migrations.versions.0005_postgresql_schema_privileges")
        runtime = policy.quote_identifier(policy.postgresql_role_config().runtime_role)
        op.execute(f"REVOKE ALL ON key_reservations FROM {runtime}")
        op.execute(f"GRANT SELECT, INSERT ON key_reservations TO {runtime}")
    elif not op.get_context().as_sql:
        db = op.get_bind()
        for value in db.scalars(sa.text("SELECT public_key FROM inbound_authorized_keys")):
            db.execute(table.insert().values(digest=sha256(b64decode(value.split()[1], validate=True)).digest()))
    op.add_column("end_user_roots", sa.Column("provisioning_policy", sa.String(16), nullable=False,
                  server_default="generate"))
    op.add_column("portal_credentials", sa.Column("origin", sa.String(16), nullable=False,
                  server_default="generated"))


def downgrade() -> None:
    if op.get_context().as_sql or op.get_bind().scalar(sa.text(
            "SELECT EXISTS(SELECT 1 FROM key_reservations) OR "
            "EXISTS(SELECT 1 FROM end_user_roots WHERE provisioning_policy <> 'generate')")):
        raise RuntimeError("Cannot discard key reservations or provisioning policies")
    with op.batch_alter_table("portal_credentials") as batch:
        batch.drop_column("origin")
    with op.batch_alter_table("end_user_roots") as batch:
        batch.drop_column("provisioning_policy")
    op.drop_table("key_reservations")
