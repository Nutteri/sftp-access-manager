"""Separate, closed configuration schemas for system services."""
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator
from sqlalchemy.engine import URL

from sftp_access_manager.config.settings import Settings
from sftp_access_manager.core.execution_policy import ExecutionCapability, ExecutionPolicy, ExecutionPolicyMode
from sftp_access_manager.core.validators import validate_managed_root
from sftp_access_manager.identity.key_material import cipher


class DatabaseProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, hide_input_in_errors=True)
    database_host: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]*$", max_length=253)
    database_port: int = Field(default=5432, ge=1, le=65535)
    database_name: str = Field(default="sftp_access_manager", pattern=r"^[a-z_][a-z0-9_]{0,62}$")

    def _url(self, username: str, password: SecretStr) -> str:
        if not password.get_secret_value():
            raise ValueError("Missing database password")
        return URL.create(
            "postgresql+psycopg", username=username, password=password.get_secret_value(),
            host=self.database_host, port=self.database_port, database=self.database_name,
            query={"sslrootcert": "/etc/sftp-manager/database-ca.pem"},
        ).render_as_string(hide_password=False)


class ApiProfile(DatabaseProfile):
    public_origin: str = Field(pattern=r"^https://[a-z0-9][a-z0-9.-]*(:[0-9]{1,5})?$")
    portal_host: str
    portal_port: int = Field(default=22, ge=1, le=65535)
    portal_key_days: int = Field(default=90, ge=1, le=365)
    enable_real_inventory: bool = False
    host_fingerprints: tuple[str, ...] = ()

    def settings(self, password: SecretStr, wrapping_key: SecretStr) -> Settings:
        import re
        if any(not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", key) for key in self.host_fingerprints):
            raise ValueError("Invalid host fingerprint")
        result = Settings(managed_host=True, host_fingerprints=self.host_fingerprints,
            database_url=self._url("sftpm_api", password), database_require_ssl=True,
            database_ssl_mode="verify-full", database_validate_on_startup=True,
            public_origin=self.public_origin, portal_host=self.portal_host, portal_port=self.portal_port,
            portal_key_days=self.portal_key_days, portal_wrapping_key=wrapping_key,
            enable_real_inventory=self.enable_real_inventory, real_execution_enabled=False,
        )
        cipher(result)
        return result


class WorkerProfile(DatabaseProfile):
    managed_root: str
    managed_host: bool = False
    real_execution_enabled: bool = False
    capabilities: tuple[ExecutionCapability, ...] = ()
    enforce_expiry: bool = False
    poll_seconds: int = Field(default=5, ge=1, le=60)
    claim_timeout_seconds: int = Field(default=120, ge=30, le=3600)

    @model_validator(mode="after")
    def check_policy(self) -> Self:
        from sftp_access_manager.worker.runtime_policy import COMMANDS
        root = self.managed_root
        if self.managed_host:
            from sftp_access_manager.core.host_layout import HostRoot
            HostRoot(root)
        if root.startswith("//") or str(validate_managed_root(root)) != root:
            raise ValueError("Expected a canonical managed root")
        if len(set(self.capabilities)) != len(self.capabilities) or set(self.capabilities) - COMMANDS.keys():
            raise ValueError("Unsupported or duplicate execution capability")
        if self.real_execution_enabled and not self.capabilities:
            raise ValueError("Execution requires explicit capabilities")
        if self.enforce_expiry and (not self.real_execution_enabled or not self.managed_host or not {
            ExecutionCapability.AUTHORIZED_KEYS_REMOVE, ExecutionCapability.ACL_REMOVE_ACCESS,
            ExecutionCapability.ACL_REMOVE_DEFAULT,
        }.issubset(self.capabilities)):
            raise ValueError("Automatic expiry requires managed key and both ACL removal capabilities")
        return self

    def settings(self, password: SecretStr) -> Settings:
        return Settings(
            database_url=self._url("sftpm_worker", password), database_require_ssl=True,
            database_ssl_mode="verify-full", database_validate_on_startup=True,
            managed_roots=[self.managed_root], sftp_root=self.managed_root,
            real_execution_enabled=self.real_execution_enabled, portal_wrapping_key=None,
        )

    def policy(self) -> ExecutionPolicy:
        if not self.real_execution_enabled:
            return ExecutionPolicy(mode=ExecutionPolicyMode.DRY_RUN_ONLY)
        return ExecutionPolicy(mode=ExecutionPolicyMode.RESTRICTED_CAPABILITIES,
                               allowed_capabilities=frozenset(self.capabilities), enforce_expiry=self.enforce_expiry)
