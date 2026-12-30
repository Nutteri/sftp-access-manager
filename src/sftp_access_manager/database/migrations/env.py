"""Alembic migration environment."""

from __future__ import annotations

import os
import re
from logging.config import fileConfig

from alembic import context
from sqlalchemy import Connection, engine_from_config, pool, text
from sqlalchemy.engine import make_url

from sftp_access_manager.database.base import Base
from sftp_access_manager.database import models  # noqa: F401

POSTGRESQL_BACKENDS = frozenset({"postgresql", "postgres"})
DEFAULT_APPLICATION_SCHEMA = "sftp_access_manager"
IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def application_schema() -> str:
    """Return the PostgreSQL application schema for migration execution."""
    x_arguments = context.get_x_argument(as_dictionary=True)
    return (
        x_arguments.get("application_schema")
        or os.environ.get("SFTP_ACCESS_MANAGER_DATABASE_APPLICATION_SCHEMA")
        or DEFAULT_APPLICATION_SCHEMA
    )


def is_postgresql_url(url: str | None) -> bool:
    """Return whether an Alembic URL targets PostgreSQL."""
    if not url:
        return False
    return make_url(url).get_backend_name() in POSTGRESQL_BACKENDS


def quote_identifier(identifier: str) -> str:
    """Quote a PostgreSQL identifier after basic validation."""
    if not IDENTIFIER_PATTERN.fullmatch(identifier):
        raise ValueError(f"invalid PostgreSQL identifier: {identifier!r}")
    return f'"{identifier}"'


def configure_postgresql_search_path(connection: Connection, schema: str) -> None:
    """Create the application schema and use it for this migration connection."""
    quoted_schema = quote_identifier(schema)
    connection.execute(text(f"CREATE SCHEMA IF NOT EXISTS {quoted_schema}"))
    connection.execute(text(f"SET search_path TO {quoted_schema}, pg_catalog"))
    connection.commit()


def offline_postgresql_setup(schema: str) -> None:
    """Emit PostgreSQL schema setup SQL for offline migration generation."""
    quoted_schema = quote_identifier(schema)
    context.execute(f"CREATE SCHEMA IF NOT EXISTS {quoted_schema}")
    context.execute(f"SET search_path TO {quoted_schema}, pg_catalog")


def run_migrations_offline() -> None:
    """Run migrations without a database connection."""
    url = config.get_main_option("sqlalchemy.url")
    schema = application_schema()
    is_postgresql = is_postgresql_url(url)
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        version_table_schema=schema if is_postgresql else None,
    )

    with context.begin_transaction():
        if is_postgresql:
            offline_postgresql_setup(schema)
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations with a database connection."""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        schema = application_schema()
        is_postgresql = connection.dialect.name in POSTGRESQL_BACKENDS
        if is_postgresql:
            configure_postgresql_search_path(connection, schema)
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            version_table_schema=schema if is_postgresql else None,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
