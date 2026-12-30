"""Database engine, pooling, and startup validation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError

from sftp_access_manager.config.settings import Settings

POSTGRESQL_BACKENDS = frozenset({"postgresql", "postgres"})
SQLITE_BACKENDS = frozenset({"sqlite"})
SUPPORTED_SSL_MODES = frozenset({"disable", "allow", "prefer", "require", "verify-ca", "verify-full"})
TLS_ENFORCING_SSL_MODES = frozenset({"require", "verify-ca", "verify-full"})


class DatabaseConfigurationError(ValueError):
    """Raised when database runtime configuration is invalid."""


class DatabaseStartupValidationError(RuntimeError):
    """Raised when startup database validation fails."""


@dataclass(frozen=True)
class DatabaseStartupValidationResult:
    """Successful PostgreSQL startup validation details."""

    server_version: str
    application_schema: str
    search_path: tuple[str, ...]
    tls_active: bool | None


def build_engine(
    database_url: str,
    *,
    echo: bool = False,
    ssl_mode: str | None = None,
    connect_timeout: int | None = None,
    pool_size: int | None = None,
    max_overflow: int | None = None,
    application_schema: str = "sftp_access_manager",
    require_ssl: bool = False,
    disable_prepared_statements: bool = True,
) -> Engine:
    """Build a SQLAlchemy engine with PostgreSQL-aware runtime options."""
    url = make_url(database_url)
    backend = url.get_backend_name()
    keyword_arguments: dict[str, Any] = {"echo": echo, "future": True, "hide_parameters": True}

    if backend in POSTGRESQL_BACKENDS:
        validate_postgresql_configuration(
            ssl_mode=ssl_mode or url.query.get("sslmode"),
            connect_timeout=connect_timeout,
            pool_size=pool_size,
            max_overflow=max_overflow,
            application_schema=application_schema,
            require_ssl=require_ssl,
        )
        connect_arguments: dict[str, object] = {}
        if ssl_mode is not None:
            connect_arguments["sslmode"] = ssl_mode
        if connect_timeout is not None:
            connect_arguments["connect_timeout"] = connect_timeout
        if disable_prepared_statements:
            connect_arguments["prepare_threshold"] = None
        if connect_arguments:
            keyword_arguments["connect_args"] = connect_arguments
        if pool_size is not None:
            keyword_arguments["pool_size"] = pool_size
        if max_overflow is not None:
            keyword_arguments["max_overflow"] = max_overflow
        keyword_arguments["pool_pre_ping"] = True
        keyword_arguments["execution_options"] = {"schema_translate_map": {None: application_schema}}
    elif backend in SQLITE_BACKENDS:
        validate_sqlite_configuration(
            ssl_mode=ssl_mode,
            connect_timeout=connect_timeout,
            pool_size=pool_size,
            max_overflow=max_overflow,
            require_ssl=require_ssl,
        )
    else:
        raise DatabaseConfigurationError(f"unsupported database backend: {backend}")

    return create_engine(database_url, **keyword_arguments)


def build_engine_from_settings(settings: Settings, *, echo: bool = False) -> Engine:
    """Build a SQLAlchemy engine from environment-backed application settings."""
    return build_engine(
        settings.database_url,
        echo=echo,
        ssl_mode=settings.database_ssl_mode,
        connect_timeout=settings.database_connect_timeout,
        pool_size=settings.database_pool_size,
        max_overflow=settings.database_max_overflow,
        application_schema=settings.database_application_schema,
        require_ssl=settings.database_require_ssl,
        disable_prepared_statements=settings.database_disable_prepared_statements,
    )


def validate_postgresql_configuration(
    *,
    ssl_mode: str | None,
    connect_timeout: int | None,
    pool_size: int | None,
    max_overflow: int | None,
    application_schema: str,
    require_ssl: bool,
) -> None:
    """Validate PostgreSQL engine configuration before creating an engine."""
    if not application_schema:
        raise DatabaseConfigurationError("PostgreSQL application schema must be configured")
    if ssl_mode is not None and ssl_mode not in SUPPORTED_SSL_MODES:
        raise DatabaseConfigurationError(f"unsupported PostgreSQL ssl mode: {ssl_mode}")
    if require_ssl and ssl_mode not in TLS_ENFORCING_SSL_MODES:
        raise DatabaseConfigurationError(
            "PostgreSQL SSL is required but SFTP_ACCESS_MANAGER_DATABASE_SSL_MODE "
            "is not one of require, verify-ca, or verify-full"
        )
    if connect_timeout is not None and connect_timeout <= 0:
        raise DatabaseConfigurationError("database connect timeout must be greater than zero")
    if pool_size is not None and pool_size <= 0:
        raise DatabaseConfigurationError("database pool size must be greater than zero")
    if max_overflow is not None and max_overflow < 0:
        raise DatabaseConfigurationError("database max overflow must be zero or greater")


def validate_sqlite_configuration(
    *,
    ssl_mode: str | None,
    connect_timeout: int | None,
    pool_size: int | None,
    max_overflow: int | None,
    require_ssl: bool,
) -> None:
    """Validate SQLite configuration while preserving lightweight development workflows."""
    if require_ssl:
        raise DatabaseConfigurationError("database SSL cannot be required for SQLite")
    if ssl_mode is not None:
        raise DatabaseConfigurationError("database SSL mode is only supported for PostgreSQL")
    if connect_timeout is not None or pool_size is not None or max_overflow is not None:
        raise DatabaseConfigurationError("database pooling and timeout settings are only supported for PostgreSQL")


def validate_database_startup(engine: Engine, settings: Settings) -> DatabaseStartupValidationResult | None:
    """Validate PostgreSQL reachability and runtime assumptions at startup."""
    if engine.dialect.name not in POSTGRESQL_BACKENDS:
        return None

    application_schema = settings.database_application_schema
    validate_postgresql_configuration(
        ssl_mode=settings.database_ssl_mode or engine.url.query.get("sslmode"),
        connect_timeout=settings.database_connect_timeout,
        pool_size=settings.database_pool_size,
        max_overflow=settings.database_max_overflow,
        application_schema=application_schema,
        require_ssl=settings.database_require_ssl,
    )

    try:
        with engine.connect() as connection:
            server_version = str(connection.execute(text("select current_setting('server_version')")).scalar_one())
            schema_name = connection.execute(
                text("select to_regnamespace(:application_schema)"),
                {"application_schema": application_schema},
            ).scalar_one_or_none()
            if schema_name is None:
                raise DatabaseStartupValidationError(
                    f"PostgreSQL application schema '{application_schema}' is not reachable. "
                    "Run the M4.4 Alembic migration and schema initialization procedure before startup."
                )
            search_path = normalize_search_path_result(
                connection.execute(text("select current_schemas(false)")).scalar_one()
            )
            validate_search_path(application_schema=application_schema, search_path=search_path)
            tls_active = validate_tls_state(connection) if settings.database_require_ssl else None
    except DatabaseStartupValidationError:
        raise
    except SQLAlchemyError as error:
        raise DatabaseStartupValidationError(f"PostgreSQL startup validation failed: {error}") from error

    return DatabaseStartupValidationResult(
        server_version=server_version,
        application_schema=application_schema,
        search_path=search_path,
        tls_active=tls_active,
    )


def normalize_search_path_result(value: object) -> tuple[str, ...]:
    """Normalize PostgreSQL current_schemas output from DBAPI-specific shapes."""
    if isinstance(value, list | tuple):
        return tuple(str(item) for item in value)
    if isinstance(value, str):
        stripped = value.strip("{}")
        if not stripped:
            return ()
        return tuple(part.strip().strip('"') for part in stripped.split(",") if part.strip())
    raise DatabaseStartupValidationError(f"unexpected PostgreSQL search_path result: {value!r}")


def validate_search_path(*, application_schema: str, search_path: tuple[str, ...]) -> None:
    """Validate that PostgreSQL role-level search path hardening is in effect."""
    if not search_path or search_path[0] != application_schema:
        raise DatabaseStartupValidationError(
            "PostgreSQL search_path must start with "
            f"'{application_schema}'. Configure role-level search_path as "
            f"'{application_schema}, pg_catalog'."
        )
    if "public" in search_path:
        raise DatabaseStartupValidationError(
            "PostgreSQL search_path must not include public for application roles. "
            "Remove public from role-level search_path to avoid schema hijacking."
        )
    if "pg_catalog" not in search_path:
        raise DatabaseStartupValidationError(
            "PostgreSQL search_path must include pg_catalog after the application schema."
        )


def validate_tls_state(connection: Any) -> bool:
    """Validate that the PostgreSQL backend reports TLS for the current connection."""
    tls_active = connection.execute(
        text("select ssl from pg_stat_ssl where pid = pg_backend_pid()")
    ).scalar_one_or_none()
    if tls_active is not True:
        raise DatabaseStartupValidationError(
            "PostgreSQL SSL is required but pg_stat_ssl does not report TLS for this connection."
        )
    return True
