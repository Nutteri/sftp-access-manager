"""Human login and explicit resource ownership. Legacy rows start quarantined."""
from alembic import op
import sqlalchemy as sa

revision = "0009_human_identities"
down_revision = "0008_grant_expiry"
branch_labels = None
depends_on = None

OWNED = ("users", "roles", "folders", "permission_grants", "jobs", "audit_events")


def timestamps() -> list[sa.Column]:
    return [sa.Column(name, sa.DateTime(), nullable=False) for name in ("created_at", "updated_at")]


def upgrade() -> None:
    if not op.get_context().as_sql and op.get_bind().scalar(sa.text(
        "SELECT count(*) FROM principals WHERE principal_type='superuser'"
    )) > 1:
        raise RuntimeError("Resolve duplicate superusers before upgrading")
    condition = sa.text("principal_type = 'superuser'")
    op.create_index("uq_one_superuser", "principals", ["principal_type"], unique=True,
                    sqlite_where=condition, postgresql_where=condition)
    op.add_column("principals", sa.Column("last_login_at", sa.DateTime()))
    op.add_column("principals", sa.Column("created_by_id", sa.String(64)))
    op.add_column("principals", sa.Column("deleted_at", sa.DateTime()))
    op.execute("UPDATE administrative_role_assignments SET is_active=false WHERE principal_id IN "
               "(SELECT id FROM principals WHERE principal_type='superuser')")
    op.create_table("managed_sftp_roots", sa.Column("id", sa.String(), primary_key=True),
                    sa.Column("path", sa.String(4096), nullable=False, unique=True), *timestamps())
    for name in ("administrator_roots", "end_user_roots"):
        op.create_table(name,
            sa.Column("principal_id", sa.String(), sa.ForeignKey("principals.id"), primary_key=True),
            sa.Column("root_id", sa.String(), sa.ForeignKey("managed_sftp_roots.id"),
                      nullable=False, primary_key=name == "administrator_roots"))
    op.create_table("password_credentials",
        sa.Column("principal_id", sa.String(), sa.ForeignKey("principals.id"), primary_key=True),
        sa.Column("verifier", sa.String(256), nullable=False),
        sa.Column("must_change", sa.Boolean(), nullable=False),
        sa.Column("failures", sa.Integer(), nullable=False),
        sa.Column("locked_until", sa.DateTime()), *timestamps())
    op.create_table("login_sessions",
        sa.Column("digest", sa.String(64), primary_key=True),
        sa.Column("principal_id", sa.String(), sa.ForeignKey("principals.id"), nullable=False, index=True),
        sa.Column("plane", sa.String(16), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("idle_until", sa.DateTime(), nullable=False))
    if op.get_context().dialect.name == "postgresql":
        from importlib import import_module

        policy = import_module("sftp_access_manager.database.migrations.versions.0005_postgresql_schema_privileges")
        runtime = policy.quote_identifier(policy.postgresql_role_config().runtime_role)
        op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON managed_sftp_roots, administrator_roots, "
                   f"end_user_roots, password_credentials, login_sessions TO {runtime}")
    for table in OWNED:
        if op.get_context().dialect.name == "sqlite":
            op.execute(f"ALTER TABLE {table} ADD COLUMN root_id VARCHAR REFERENCES managed_sftp_roots(id)")
        else:
            op.add_column(table, sa.Column("root_id", sa.String(), sa.ForeignKey("managed_sftp_roots.id")))
        op.create_index(f"ix_{table}_root_id", table, ["root_id"])


def downgrade() -> None:
    if not op.get_context().as_sql and op.get_bind().scalar(sa.text("SELECT count(*) FROM managed_sftp_roots")):
        raise RuntimeError("Cannot discard installed root boundaries")
    for table in OWNED:
        op.drop_index(f"ix_{table}_root_id", table_name=table)
        op.drop_column(table, "root_id")
    for name in ("login_sessions", "password_credentials", "end_user_roots", "administrator_roots", "managed_sftp_roots"):
        op.drop_table(name)
    for column in ("last_login_at", "created_by_id", "deleted_at"):
        op.drop_column("principals", column)
    op.drop_index("uq_one_superuser", table_name="principals")
