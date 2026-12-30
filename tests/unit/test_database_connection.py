"""Database runtime configuration tests."""

from __future__ import annotations

import pytest

from sftp_access_manager.config.settings import Settings
from sftp_access_manager.database.connection import (
    DatabaseConfigurationError,
    DatabaseStartupValidationError,
    build_engine,
    build_engine_from_settings,
    normalize_search_path_result,
    validate_search_path,
)


def test_postgresql_engine_uses_pooling_schema_translation_and_pg_bouncer_safe_connect_args(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_create_engine(database_url: str, **kwargs: object) -> object:
        captured["database_url"] = database_url
        captured["kwargs"] = kwargs
        return object()

    monkeypatch.setattr("sftp_access_manager.database.connection.create_engine", fake_create_engine)

    build_engine(
        "postgresql+psycopg://app:secret@db.example/sftp_access_manager",
        ssl_mode="verify-full",
        connect_timeout=5,
        pool_size=7,
        max_overflow=3,
        application_schema="sftp_access_manager",
        require_ssl=True,
    )

    assert captured["database_url"] == "postgresql+psycopg://app:secret@db.example/sftp_access_manager"
    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["pool_size"] == 7
    assert kwargs["max_overflow"] == 3
    assert kwargs["pool_pre_ping"] is True
    assert kwargs["execution_options"] == {"schema_translate_map": {None: "sftp_access_manager"}}
    assert kwargs["connect_args"] == {
        "sslmode": "verify-full",
        "connect_timeout": 5,
        "prepare_threshold": None,
    }


def test_sqlite_engine_rejects_postgresql_only_options() -> None:
    with pytest.raises(DatabaseConfigurationError, match="only supported for PostgreSQL"):
        build_engine("sqlite:///:memory:", pool_size=5)


def test_require_ssl_rejects_non_tls_postgresql_ssl_modes() -> None:
    with pytest.raises(DatabaseConfigurationError, match="SSL is required"):
        build_engine(
            "postgresql+psycopg://app:secret@db.example/sftp_access_manager",
            ssl_mode="prefer",
            require_ssl=True,
        )


def test_build_engine_from_settings_passes_postgresql_runtime_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake_build_engine(database_url: str, **kwargs: object) -> object:
        captured["database_url"] = database_url
        captured["kwargs"] = kwargs
        return object()

    monkeypatch.setattr("sftp_access_manager.database.connection.build_engine", fake_build_engine)

    build_engine_from_settings(
        Settings(
            database_url="postgresql+psycopg://app:secret@db.example/sftp_access_manager",
            database_ssl_mode="verify-full",
            database_connect_timeout=10,
            database_pool_size=4,
            database_max_overflow=2,
            database_require_ssl=True,
            database_application_schema="sftp_access_manager",
        )
    )

    assert captured["database_url"] == "postgresql+psycopg://app:secret@db.example/sftp_access_manager"
    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["ssl_mode"] == "verify-full"
    assert kwargs["connect_timeout"] == 10
    assert kwargs["pool_size"] == 4
    assert kwargs["max_overflow"] == 2
    assert kwargs["require_ssl"] is True
    assert kwargs["application_schema"] == "sftp_access_manager"


def test_search_path_validation_requires_application_schema_first_and_no_public() -> None:
    validate_search_path(
        application_schema="sftp_access_manager",
        search_path=("sftp_access_manager", "pg_catalog"),
    )

    with pytest.raises(DatabaseStartupValidationError, match="must start"):
        validate_search_path(application_schema="sftp_access_manager", search_path=("pg_catalog",))

    with pytest.raises(DatabaseStartupValidationError, match="must not include public"):
        validate_search_path(
            application_schema="sftp_access_manager",
            search_path=("sftp_access_manager", "public", "pg_catalog"),
        )


def test_search_path_result_normalization_accepts_common_driver_shapes() -> None:
    assert normalize_search_path_result(["sftp_access_manager", "pg_catalog"]) == (
        "sftp_access_manager",
        "pg_catalog",
    )
    assert normalize_search_path_result("{sftp_access_manager,pg_catalog}") == (
        "sftp_access_manager",
        "pg_catalog",
    )
