"""Single-root human access to managed targets and individual key ownership."""
from importlib import import_module

from alembic import op
import sqlalchemy as sa

revision = "0010_entitlements"
down_revision = "0009_human_identities"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Already installed M1 systems have a seeded platform_admin. Fresh installs seed later.
    from uuid import uuid4
    for permission in ("human.manage", "entitlement.manage"):
        op.execute(sa.text(
            "INSERT INTO administrative_permissions (id, name, created_at) "
            "SELECT :id, :name, CURRENT_TIMESTAMP WHERE EXISTS "
            "(SELECT 1 FROM administrative_roles WHERE name='platform_admin' AND is_system_role) "
            "AND NOT EXISTS (SELECT 1 FROM administrative_permissions WHERE name=:name)"
        ).bindparams(id=str(uuid4()), name=permission))
        op.execute(sa.text(
            "INSERT INTO administrative_role_permissions (id, role_id, permission_id, created_at) "
            "SELECT :id, r.id, p.id, CURRENT_TIMESTAMP FROM administrative_roles r "
            "CROSS JOIN administrative_permissions p WHERE r.name='platform_admin' AND r.is_system_role "
            "AND p.name=:name AND NOT EXISTS (SELECT 1 FROM administrative_role_permissions rp "
            "WHERE rp.role_id=r.id AND rp.permission_id=p.id)"
        ).bindparams(id=str(uuid4()), name=permission))
    op.create_table("entitlements",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("root_id", sa.String(), sa.ForeignKey("managed_sftp_roots.id"), nullable=False, index=True),
        sa.Column("principal_id", sa.String(), sa.ForeignKey("principals.id"), nullable=False),
        sa.Column("target_id", sa.String(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("target_name", sa.String(32), nullable=False),
        sa.Column("created_by_id", sa.String(), sa.ForeignKey("principals.id"), nullable=False),
        sa.Column("removal_job_id", sa.String(), sa.ForeignKey("jobs.id")),
        *(sa.Column(field, sa.DateTime(), nullable=field not in ("created_at", "updated_at"))
          for field in ("expires_at", "disabled_at", "deleted_at", "created_at", "updated_at")))
    live = sa.text("deleted_at IS NULL")
    op.create_index("uq_live_entitlement", "entitlements", ["principal_id", "target_id"],
                    unique=True, sqlite_where=live, postgresql_where=live)
    if op.get_context().dialect.name == "sqlite":
        op.execute("ALTER TABLE inbound_authorized_keys ADD COLUMN entitlement_id VARCHAR REFERENCES entitlements(id)")
    else:
        op.add_column("inbound_authorized_keys", sa.Column("entitlement_id", sa.String(), sa.ForeignKey("entitlements.id")))
        policy = import_module("sftp_access_manager.database.migrations.versions.0005_postgresql_schema_privileges")
        runtime = policy.quote_identifier(policy.postgresql_role_config().runtime_role)
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON entitlements TO {runtime}")
    op.create_index("ix_inbound_authorized_keys_entitlement_id", "inbound_authorized_keys", ["entitlement_id"])


def downgrade() -> None:
    if not op.get_context().as_sql and op.get_bind().scalar(sa.text("SELECT count(*) FROM entitlements")):
        raise RuntimeError("Cannot discard entitlement and credential ownership history")
    op.drop_index("ix_inbound_authorized_keys_entitlement_id", table_name="inbound_authorized_keys")
    op.drop_column("inbound_authorized_keys", "entitlement_id")
    op.drop_table("entitlements")
