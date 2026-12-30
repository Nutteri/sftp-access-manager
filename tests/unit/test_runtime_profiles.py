"""M5 role boundaries, approved command sets, and packaging."""
from base64 import b64encode
import json
import os
from pathlib import Path
from stat import S_IFREG

import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.api.app import create_app
from sftp_access_manager.core.execution_policy import ExecutionCapability as Cap
from sftp_access_manager.core.validators import validate_linux_group_name, validate_linux_username
from sftp_access_manager.errors.validation import ValidationError as PathError
from sftp_access_manager.identity.boundary import BoundaryViolation
from sftp_access_manager.identity.key_material import KeyStorageError
from sftp_access_manager.linux.executor import (
    CommandNotAllowedError, RealExecutionDisabledError, _credential, _service_mode, service_credentials,
)
from sftp_access_manager.runtime.profiles import ApiProfile, WorkerProfile
from sftp_access_manager.runtime.worker import build_worker
from tests.unit.test_admin_management_api import factory

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
PASSWORD = SecretStr("unique-local-test-secret")
HOST = "db.example.test"


def test_api_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    profile = ApiProfile.model_validate_json((DEPLOY / "api.example.json").read_bytes())
    with pytest.raises(KeyStorageError):
        profile.settings(PASSWORD, SecretStr("invalid"))
    settings = profile.settings(PASSWORD, SecretStr(b64encode(bytes(32)).decode()))
    assert not settings.real_execution_enabled
    assert settings.database_require_ssl and settings.database_ssl_mode == "verify-full"
    assert PASSWORD.get_secret_value() not in repr(settings)
    assert "database_url" not in settings.model_dump()
    assert make_url(settings.database_url).username == "sftpm_api"
    monkeypatch.setenv("SFTP_ACCESS_MANAGER_DATABASE_URL", "sqlite://")
    monkeypatch.setattr("sftp_access_manager.api.app.build_engine_from_settings", lambda _: None)
    app = create_app(settings=settings)
    assert make_url(app.state.settings.database_url).username == "sftpm_api"
    assert app.openapi_url is None


def test_reject_cross_role_settings() -> None:
    with pytest.raises(ValidationError):
        ApiProfile.model_validate_json((DEPLOY / "worker.example.json").read_bytes())
    with pytest.raises(ValidationError):
        WorkerProfile.model_validate_json((DEPLOY / "api.example.json").read_bytes())
    with pytest.raises(ValidationError):
        ApiProfile(database_host=HOST, portal_host=HOST, public_origin="https://test", real_execution_enabled=True)
    with pytest.raises(ValidationError):
        WorkerProfile(database_host=HOST, managed_root="/sftp/a", portal_wrapping_key="invalid")


@pytest.mark.parametrize("root", ["/", "/etc/users", "/sftp/a/../b", "//sftp", "/sftp/a/"])
def test_worker_root_guard(root: str) -> None:
    with pytest.raises((PathError, ValidationError)):
        WorkerProfile(database_host=HOST, managed_root=root)


@pytest.mark.parametrize("names", [[], ["sshd_config_modify"], ["selinux_modify"], ["user_create"] * 2,
                                   ["unknown"]])
def test_unapproved_capability_set(names: list[str]) -> None:
    with pytest.raises(ValidationError):
        WorkerProfile.model_validate_json(json.dumps(dict(database_host=HOST, managed_root="/sftp/a",
                                                           real_execution_enabled=True, capabilities=names)))


def test_dry_worker(factory: sessionmaker[Session]) -> None:
    profile = WorkerProfile.model_validate_json((DEPLOY / "worker.example.json").read_bytes())
    settings = profile.settings(PASSWORD)
    assert make_url(settings.database_url).username == "sftpm_worker"
    assert not settings.portal_wrapping_key and not settings.real_execution_enabled
    with factory() as db, pytest.raises(BoundaryViolation):
        build_worker(db, profile)
    with factory() as db:
        worker = build_worker(db, WorkerProfile(database_host=HOST, managed_root="/sftp/a"))
        assert not worker.apply.real_execution_enabled
        assert not any(worker.apply.execution_policy.decide(cap).allowed for cap in Cap)
        with pytest.raises(RealExecutionDisabledError):
            worker.apply.executor.run(["getent", "passwd"])


def test_restricted_worker(factory: sessionmaker[Session]) -> None:
    profile = WorkerProfile.model_validate_json(json.dumps(dict(database_host=HOST, managed_root="/sftp/a",
        real_execution_enabled=True, capabilities=["acl_remove_access", "authorized_keys_remove"])))
    with factory() as db:
        worker = build_worker(db, profile)
        assert db.info["root_path"] == "/sftp/a"
        assert worker.apply.managed_roots == ("/sftp/a",)
        allowed = {cap for cap in Cap if worker.apply.execution_policy.decide(cap).allowed}
        assert allowed == {Cap.ACL_REMOVE_ACCESS, Cap.AUTHORIZED_KEYS_REMOVE}
        with pytest.raises(CommandNotAllowedError):
            worker.apply.executor.run(["userdel", "--", "nobody"])
        with pytest.raises(CommandNotAllowedError):
            worker.apply.executor.run(["cat", "/sftp/b/alice/.ssh/authorized_keys"])


@pytest.mark.parametrize("role", ["api", "worker"])
def test_service_account_is_reserved(role: str) -> None:
    name = "sftpm-" + role
    for validator in (validate_linux_username, validate_linux_group_name):
        with pytest.raises(PathError):
            validator(name)
    unit = (DEPLOY / "systemd" / f"sftp-manager-{role}.service").read_text()
    assert f"User={name}" in unit and f"Group={name}" in unit
    assert "NoNewPrivileges=yes" in unit and "CapabilityBoundingSet=\n" in unit
    assert ("portal-key" in unit) == (role == "api")
    assert "Environment=SFTP_ACCESS_MANAGER_" not in unit
    assert f"u {name} " in (DEPLOY / "sysusers.d/sftp-manager.conf").read_text()
    assert f"/etc/sftp-manager/{role} 0700 root root" in (DEPLOY / "tmpfiles.d/sftp-manager.conf").read_text()
    with pytest.raises((RuntimeError, KeyError)):
        service_credentials(role)


@pytest.mark.skipif(os.name != "posix", reason="Linux credential file checks")
def test_credential_modes(tmp_path: Path) -> None:
    fd = os.open(tmp_path, os.O_DIRECTORY)
    try:
        secret = tmp_path / "secret"
        secret.write_text("test-only\n")
        secret.chmod(0o400)
        assert _credential(fd, "secret", os.getuid()) == "test-only"
        secret.chmod(0o644)
        with pytest.raises(RuntimeError):
            _credential(fd, "secret", os.getuid())
        (tmp_path / "link").symlink_to(secret)
        with pytest.raises(OSError):
            _credential(fd, "link", os.getuid())
        root_acl = os.stat_result((S_IFREG | 0o440, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        assert _service_mode(root_acl, 0o400)
    finally:
        os.close(fd)


@pytest.mark.skipif(os.name != "posix", reason="Linux service credentials")
def test_unit_delivery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import grp
    import pwd
    from types import SimpleNamespace

    uid = os.getuid()
    if not uid:
        pytest.skip("Root cannot be a runtime service account")
    for key in list(os.environ):
        if key.upper().startswith(("PG", "SFTP_ACCESS_MANAGER_")):
            monkeypatch.delenv(key)
    mount = "/run/credentials/sftp-manager-worker.service"
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", mount)
    monkeypatch.setattr(pwd, "getpwuid", lambda _: SimpleNamespace(pw_name="sftpm-worker"))
    monkeypatch.setattr(grp, "getgrgid", lambda _: SimpleNamespace(gr_name="sftpm-worker"))
    monkeypatch.setattr(os, "getgroups", lambda: [])
    for key in ("profile.json", "database-password"):
        (tmp_path / key).write_text("test-only")
        (tmp_path / key).chmod(0o400)
    tmp_path.chmod(0o500)
    original = os.open
    try:
        monkeypatch.setattr(os, "open", lambda path, flags, **kw: original(
            tmp_path if path == mount else path, flags, **kw))
        with pytest.raises(RuntimeError, match="Unsafe credential mount"):
            service_credentials("worker")
        monkeypatch.setattr(os, "fstatvfs", lambda _: SimpleNamespace(f_flag=os.ST_RDONLY))
        assert service_credentials("worker") == {"profile.json": "test-only", "database-password": "test-only"}
        with pytest.raises(RuntimeError, match="identity"):
            service_credentials("api")
        monkeypatch.setenv("SFTP_ACCESS_MANAGER_REAL_EXECUTION_ENABLED", "true")
        with pytest.raises(RuntimeError, match="override"):
            service_credentials("worker")
    finally:
        tmp_path.chmod(0o700)
