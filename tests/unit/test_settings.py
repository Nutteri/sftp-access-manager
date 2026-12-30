"""Unit tests for runtime settings."""

from __future__ import annotations

import pytest

from sftp_access_manager.config.settings import Settings, get_settings, parse_list_setting


def test_managed_roots_default_to_empty_list() -> None:
    settings = Settings()

    assert settings.managed_roots == []


def test_parse_list_setting_accepts_json_and_separated_values() -> None:
    assert parse_list_setting('["/tmp/sftp-manager-test"]') == ["/tmp/sftp-manager-test"]
    assert parse_list_setting("/tmp/one,/tmp/two") == ["/tmp/one", "/tmp/two"]


def test_settings_accepts_managed_roots_as_plain_string() -> None:
    settings = Settings(managed_roots="/tmp/sftp-manager-test")

    assert settings.managed_roots == ["/tmp/sftp-manager-test"]


def test_settings_loads_plain_managed_roots_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_MANAGED_ROOTS", "/tmp/sftp-manager-test")

    settings = get_settings()

    assert settings.managed_roots == ["/tmp/sftp-manager-test"]


def test_settings_loads_explicit_rbac_bootstrap_identity_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_RBAC_BOOTSTRAP_USERNAME", "root-admin")
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_RBAC_BOOTSTRAP_EMAIL", "root-admin@example.test")

    settings = get_settings()

    assert settings.rbac_bootstrap_username == "root-admin"
    assert settings.rbac_bootstrap_email == "root-admin@example.test"


def test_settings_load_postgresql_runtime_options_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_DATABASE_SSL_MODE", "verify-full")
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_DATABASE_CONNECT_TIMEOUT", "10")
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_DATABASE_POOL_SIZE", "5")
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_DATABASE_MAX_OVERFLOW", "2")
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_DATABASE_APPLICATION_SCHEMA", "sftp_access_manager")
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_DATABASE_REQUIRE_SSL", "true")
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_DATABASE_VALIDATE_ON_STARTUP", "false")
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_DATABASE_DISABLE_PREPARED_STATEMENTS", "false")

    settings = get_settings()

    assert settings.database_ssl_mode == "verify-full"
    assert settings.database_connect_timeout == 10
    assert settings.database_pool_size == 5
    assert settings.database_max_overflow == 2
    assert settings.database_application_schema == "sftp_access_manager"
    assert settings.database_require_ssl is True
    assert settings.database_validate_on_startup is False
    assert settings.database_disable_prepared_statements is False
