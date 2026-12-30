"""Apply PostgreSQL schema privilege and search-path policy.

Revision ID: 0005_postgres_schema_privs
Revises: 0004_managed_sftp_roots
Create Date: 2026-06-09
"""

from __future__ import annotations

import os
import re

from alembic import context, op

revision = "0005_postgres_schema_privs"
down_revision = "0004_managed_sftp_roots"
branch_labels = None
depends_on = None

POSTGRESQL_BACKENDS = frozenset({"postgresql", "postgres"})
DEFAULT_APPLICATION_SCHEMA = "sftp_access_manager"
DEFAULT_OWNER_ROLE = "sftp_access_manager_owner"
DEFAULT_MIGRATION_ROLE = "sftp_access_manager_migration"
DEFAULT_RUNTIME_ROLE = "sftp_access_manager_app"
IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class PostgreSQLRoleConfig:
    """PostgreSQL role names used by the application privilege model."""

    def __init__(
        self,
        owner_role: str = DEFAULT_OWNER_ROLE,
        migration_role: str = DEFAULT_MIGRATION_ROLE,
        runtime_role: str = DEFAULT_RUNTIME_ROLE,
    ) -> None:
        self.owner_role = owner_role
        self.migration_role = migration_role
        self.runtime_role = runtime_role


def upgrade() -> None:
    """Apply PostgreSQL-only schema ownership, grants, and role search paths."""
    if not is_postgresql_migration():
        return
    for statement in postgresql_privilege_statements(
        schema=application_schema(),
        roles=postgresql_role_config(),
    ):
        op.execute(statement)


def downgrade() -> None:
    """Remove PostgreSQL-only grants and role search paths without dropping schema objects."""
    if not is_postgresql_migration():
        return
    for statement in postgresql_privilege_downgrade_statements(
        schema=application_schema(),
        roles=postgresql_role_config(),
    ):
        op.execute(statement)


def is_postgresql_migration() -> bool:
    """Return whether the current Alembic bind targets PostgreSQL."""
    return op.get_bind().dialect.name in POSTGRESQL_BACKENDS


def application_schema() -> str:
    """Return the configured PostgreSQL application schema."""
    return migration_argument("application_schema", DEFAULT_APPLICATION_SCHEMA)


def postgresql_role_config() -> PostgreSQLRoleConfig:
    """Return configured PostgreSQL role names for privilege management."""
    return PostgreSQLRoleConfig(
        owner_role=migration_argument("owner_role", DEFAULT_OWNER_ROLE),
        migration_role=migration_argument("migration_role", DEFAULT_MIGRATION_ROLE),
        runtime_role=migration_argument("runtime_role", DEFAULT_RUNTIME_ROLE),
    )


def migration_argument(name: str, default: str) -> str:
    """Resolve an Alembic -x argument, environment override, or default."""
    value = context.get_x_argument(as_dictionary=True).get(name)
    if value:
        return value
    environment_name = f"SFTP_ACCESS_MANAGER_POSTGRESQL_{name.upper()}"
    return os.environ.get(environment_name, default)


def postgresql_privilege_statements(*, schema: str, roles: PostgreSQLRoleConfig) -> tuple[str, ...]:
    """Return idempotent PostgreSQL privilege and role search-path statements."""
    quoted_schema = quote_identifier(schema)
    quoted_owner = quote_identifier(roles.owner_role)
    quoted_migration = quote_identifier(roles.migration_role)
    quoted_runtime = quote_identifier(roles.runtime_role)
    search_path = f"{quoted_schema}, pg_catalog"
    return (
        f"ALTER SCHEMA {quoted_schema} OWNER TO {quoted_owner}",
        postgresql_object_ownership_statement(schema=schema, owner_role=roles.owner_role),
        f"GRANT USAGE, CREATE ON SCHEMA {quoted_schema} TO {quoted_migration}",
        f"GRANT USAGE ON SCHEMA {quoted_schema} TO {quoted_runtime}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {quoted_schema} TO {quoted_runtime}",
        f"GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA {quoted_schema} TO {quoted_runtime}",
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {quoted_owner} IN SCHEMA {quoted_schema} "
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {quoted_runtime}"
        ),
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {quoted_owner} IN SCHEMA {quoted_schema} "
            f"GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO {quoted_runtime}"
        ),
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {quoted_migration} IN SCHEMA {quoted_schema} "
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {quoted_runtime}"
        ),
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {quoted_migration} IN SCHEMA {quoted_schema} "
            f"GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO {quoted_runtime}"
        ),
        f"ALTER ROLE {quoted_owner} SET search_path = {search_path}",
        f"ALTER ROLE {quoted_migration} SET search_path = {search_path}",
        f"ALTER ROLE {quoted_runtime} SET search_path = {search_path}",
    )


def postgresql_privilege_downgrade_statements(*, schema: str, roles: PostgreSQLRoleConfig) -> tuple[str, ...]:
    """Return PostgreSQL statements that reverse grants and role search-path settings."""
    quoted_schema = quote_identifier(schema)
    quoted_owner = quote_identifier(roles.owner_role)
    quoted_migration = quote_identifier(roles.migration_role)
    quoted_runtime = quote_identifier(roles.runtime_role)
    return (
        f"ALTER ROLE {quoted_runtime} RESET search_path",
        f"ALTER ROLE {quoted_migration} RESET search_path",
        f"ALTER ROLE {quoted_owner} RESET search_path",
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {quoted_owner} IN SCHEMA {quoted_schema} "
            f"REVOKE USAGE, SELECT, UPDATE ON SEQUENCES FROM {quoted_runtime}"
        ),
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {quoted_owner} IN SCHEMA {quoted_schema} "
            f"REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM {quoted_runtime}"
        ),
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {quoted_migration} IN SCHEMA {quoted_schema} "
            f"REVOKE USAGE, SELECT, UPDATE ON SEQUENCES FROM {quoted_runtime}"
        ),
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {quoted_migration} IN SCHEMA {quoted_schema} "
            f"REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM {quoted_runtime}"
        ),
        f"REVOKE USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA {quoted_schema} FROM {quoted_runtime}",
        f"REVOKE SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {quoted_schema} FROM {quoted_runtime}",
        f"REVOKE USAGE ON SCHEMA {quoted_schema} FROM {quoted_runtime}",
        f"REVOKE USAGE, CREATE ON SCHEMA {quoted_schema} FROM {quoted_migration}",
    )


def postgresql_object_ownership_statement(*, schema: str, owner_role: str) -> str:
    """Return a PostgreSQL block that transfers current schema object ownership."""
    quote_identifier(schema)
    quote_identifier(owner_role)
    escaped_schema = schema.replace("'", "''")
    escaped_owner = owner_role.replace("'", "''")
    return f"""
DO $$
DECLARE
    object_record record;
BEGIN
    FOR object_record IN
        SELECT c.relkind, n.nspname, c.relname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = '{escaped_schema}'
          AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f')
    LOOP
        EXECUTE format(
            'ALTER %s %I.%I OWNER TO %I',
            CASE object_record.relkind
                WHEN 'S' THEN 'SEQUENCE'
                WHEN 'v' THEN 'VIEW'
                WHEN 'm' THEN 'MATERIALIZED VIEW'
                WHEN 'f' THEN 'FOREIGN TABLE'
                ELSE 'TABLE'
            END,
            object_record.nspname,
            object_record.relname,
            '{escaped_owner}'
        );
    END LOOP;
END $$"""


def quote_identifier(identifier: str) -> str:
    """Return a safely quoted PostgreSQL identifier."""
    if not IDENTIFIER_PATTERN.fullmatch(identifier):
        raise ValueError(f"invalid PostgreSQL identifier: {identifier!r}")
    return f'"{identifier}"'
