"""Centralized application settings."""

from __future__ import annotations

import os
import json
from typing import Any

from pydantic import BaseModel, ConfigDict, SecretStr, Field, field_validator

try:
    from pydantic_settings import BaseSettings, SettingsConfigDict
except ModuleNotFoundError:
    BaseSettings = BaseModel  # type: ignore[assignment]
    SettingsConfigDict = ConfigDict  # type: ignore[assignment]
    HAS_PYDANTIC_SETTINGS = False
else:
    HAS_PYDANTIC_SETTINGS = True


class Settings(BaseSettings):
    """Runtime configuration loaded from the environment."""

    model_config = SettingsConfigDict(env_prefix="SFTP_ACCESS_MANAGER_", enable_decoding=False)

    database_url: str = Field(
        default="postgresql+psycopg://sftp_access_manager:sftp_access_manager@localhost/sftp_access_manager",
        repr=False, exclude=True,
    )
    database_ssl_mode: str | None = None
    database_connect_timeout: int | None = None
    database_pool_size: int | None = None
    database_max_overflow: int | None = None
    database_application_schema: str = "sftp_access_manager"
    database_require_ssl: bool = False
    database_validate_on_startup: bool = True
    database_disable_prepared_statements: bool = True
    public_origin: str | None = None
    portal_host: str | None = Field(default=None, max_length=253, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]*$")
    portal_port: int = Field(default=22, ge=1, le=65535)
    portal_wrapping_key: SecretStr | None = None
    portal_key_days: int = Field(default=90, ge=1, le=365)
    sftp_root: str = "/srv/sftp"
    sshd_config_path: str = "/etc/ssh/sshd_config"
    enable_real_inventory: bool = False
    managed_host: bool = False
    host_fingerprints: tuple[str, ...] = ()
    real_execution_enabled: bool = False
    managed_roots: list[str] = []
    rbac_bootstrap_username: str | None = None
    rbac_bootstrap_email: str | None = None

    def __init__(self, **data: Any) -> None:
        """Initialize settings, with a small env fallback for lean test environments."""
        if not HAS_PYDANTIC_SETTINGS:
            data = {**fallback_environment_settings(), **data}
        super().__init__(**data)

    @field_validator("managed_roots", mode="before")
    @classmethod
    def parse_managed_roots(cls, value: object) -> list[str]:
        """Parse managed roots from JSON, comma-separated, or path-separated text."""
        if value is None:
            return []
        if isinstance(value, str):
            return parse_list_setting(value)
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return value
        raise ValueError("managed_roots must be a list of strings")


def get_settings() -> Settings:
    """Return application settings."""
    return Settings()


def fallback_environment_settings() -> dict[str, object]:
    """Load supported environment settings when pydantic-settings is unavailable."""
    values: dict[str, object] = {}
    field_types = {
        "database_url": str,
        "database_ssl_mode": str,
        "database_connect_timeout": int,
        "database_pool_size": int,
        "database_max_overflow": int,
        "database_application_schema": str,
        "database_require_ssl": bool,
        "database_validate_on_startup": bool,
        "database_disable_prepared_statements": bool,
        "public_origin": str,
        "portal_host": str,
        "portal_port": int,
        "portal_wrapping_key": str,
        "portal_key_days": int,
        "sftp_root": str,
        "sshd_config_path": str,
        "enable_real_inventory": bool,
        "real_execution_enabled": bool,
        "managed_roots": list,
        "rbac_bootstrap_username": str,
        "rbac_bootstrap_email": str,
    }
    for field_name, field_type in field_types.items():
        environment_name = f"SFTP_ACCESS_MANAGER_{field_name.upper()}"
        raw_value = os.environ.get(environment_name)
        if raw_value is None:
            continue
        if field_type is bool:
            values[field_name] = raw_value.strip().lower() in {"1", "true", "yes", "on"}
        elif field_type is int:
            values[field_name] = int(raw_value)
        elif field_type is list:
            values[field_name] = parse_list_setting(raw_value)
        else:
            values[field_name] = raw_value
    return values


def parse_list_setting(raw_value: str) -> list[str]:
    """Parse a string list from JSON, path-separator, or comma-separated environment syntax."""
    stripped = raw_value.strip()
    if stripped.startswith("["):
        parsed = json.loads(stripped)
        if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
            raise ValueError("list settings must contain strings")
        return parsed
    separator = os.pathsep if os.pathsep in raw_value else ","
    return [part.strip() for part in raw_value.split(separator) if part.strip()]
