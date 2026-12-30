from collections.abc import Sequence
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from sftp_access_manager.linux import installation
from sftp_access_manager.linux.executor import CommandResult
from sftp_access_manager.runtime import install
from sftp_access_manager.runtime.install_plan import (
    DEFINITIONS, ETC, NGINX, UNITS, Artifact, Site, artifacts, revision,
)
from sftp_access_manager.runtime.profiles import WorkerProfile
from sftp_access_manager.runtime.scheduler import Schedule

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
SITE = Site.model_validate_json((DEPLOY / "install.example.json").read_text())


def release(site: Site = SITE) -> dict[str, Artifact]:
    names = (*DEFINITIONS, "manager.conf", *("systemd/sftp-manager-" + unit for unit in UNITS))
    templates = {name: (DEPLOY / name).read_text() for name in names}
    frontend = {"index.html": '<script src="/assets/app.js"></script>', "assets/app.js": "test"}
    return artifacts(site, templates, frontend, ("SHA256:" + "A" * 43,))


@pytest.mark.parametrize("networks", [
    ["0.0.0.0/0"], ["127.0.0.2/32"], ["10.0.0.7/24"], ["10.0.0.0/8", "10.1.1.0/24"],
    ["10.0.0.1/32", "10.0.0.1/32"], ["::/0"], ["10.0.0.1/32; allow all;"],
    ["10.0.0.1"], ["224.0.0.1/32"], ["169.254.0.0/16"],
])
def test_management_network_guards(networks: list[str]) -> None:
    with pytest.raises(ValueError):
        Site.model_validate_json(json.dumps({**SITE.model_dump(), "management_ipv4_cidrs": networks}))


def test_management_network_plan() -> None:
    default = release()[NGINX].content
    assert "geo $realip_remote_addr" in default and "default 0;" in default
    assert "127.0.0.1/32 1;" in default and "10.1.2.3" not in default
    site = Site.model_validate_json(json.dumps({**SITE.model_dump(), "management_host": "admin.test",
                                              "management_ipv4_cidrs": ["10.1.2.3/32"]}))
    rendered = release(site)[NGINX].content
    assert "10.1.2.3/32 1;" in rendered and "manager.example.test" not in rendered
    assert rendered.index("if ($sftpm_peer_allowed") < rendered.index("location /backend/")
    assert revision(site, release(site), {}) != revision(SITE, release(), {})


@pytest.mark.parametrize("status", ["403", "401", "200", "000"])
def test_management_source_denial(status: str) -> None:
    def execute(args: Sequence[str]) -> CommandResult:
        body = {"health": '{"status":"ok"}', "users": "401", "portal": "/assets/"}.get(
            args[-1].split("/")[-1], "")
        if "--interface" in args:
            assert "127.0.0.2" in args and "X-Forwarded-For: 127.0.0.1" in args
            body = status
        return CommandResult(tuple(args), 0, body, "", False)

    executor = Mock()
    executor.run.side_effect = execute
    if status == "403":
        installation.health(executor, SITE.management_host)
    else:
        with pytest.raises(RuntimeError, match="source restriction"):
            installation.health(executor, SITE.management_host)


@pytest.mark.parametrize("changes", [
    {"roots": ["/srv/a", "/srv/a/b"], "worker_root": "/srv/a"},
    {"worker_root": "/srv/unknown"}, {"management_host": "example.test; include bad"},
    {"database_admin": "sftpm_worker"}, {"password": "forbidden"}, {"portal_port": 0},
])
def test_site_guards(changes: dict[str, object]) -> None:
    with pytest.raises((ValueError, ValidationError)):
        Site.model_validate_json(json.dumps({**SITE.model_dump(), **changes}))


def test_review_digest_and_safe_defaults() -> None:
    files = release()
    assert "ssl_protocols TLSv1.3" in files[NGINX].content
    assert all("/../" not in name and name.startswith(("/var/www/", "/etc/")) for name in files)
    for role in ("worker", "host"):
        artifact = files[ETC + "/" + role + "/profile.json"]
        assert artifact.mode == 0o600
        profile = WorkerProfile.model_validate_json(artifact.content)
        assert not profile.real_execution_enabled and profile.managed_host
    schedule = Schedule.model_validate_json(files[ETC + "/scheduler/profile.json"].content)
    assert not schedule.queue_repairs and not schedule.process_expiry
    assert revision(SITE, files, {}) == revision(SITE, release(), {})
    assert revision(SITE, files, {}) != revision(SITE, files, {"release": "other"})


def test_secrets_survive_retry_and_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    store: dict[str, str] = {}

    def inspect(path: str, **kwargs: object) -> SimpleNamespace | None:
        return SimpleNamespace(st_gid=0, st_mode=0o600) if path in store else None

    def write(path: str, content: str, *, mode: int) -> None:
        assert path not in store and mode == 0o600
        store[path] = content

    for module in (install, installation):
        monkeypatch.setattr(module, "protected_path", inspect)
        monkeypatch.setattr(module, "protected_text", store.__getitem__)
    monkeypatch.setattr(installation, "atomic_write_text_file", write)
    monkeypatch.setattr(install, "protected_digest", store.__getitem__)
    first = install.credentials(create=True)
    assert len(set(first.values())) == 4 and first["host"] == first["worker"]
    assert install.credentials(create=False) == install.credentials(create=True) == first
    store.pop(ETC + "/api/portal-key")
    with pytest.raises(ValueError, match="Restore"):
        install.credentials(create=True)


@pytest.mark.parametrize("fresh", [True, False])
def test_failed_activation_only_withdraws_new_proxy(monkeypatch: pytest.MonkeyPatch, fresh: bool) -> None:
    withdraw = Mock()
    monkeypatch.setattr(install, "matches", Mock(return_value=not fresh))
    monkeypatch.setattr(install, "publish", Mock())
    monkeypatch.setattr(install, "withdraw_new_proxy", withdraw)
    monkeypatch.setattr(install, "verify_units", Mock(side_effect=RuntimeError("invalid unit")))
    monkeypatch.setattr(install, "checked", Mock())
    with pytest.raises(RuntimeError, match="invalid unit"):
        install.start_services(SITE, Mock(), release())
    assert withdraw.call_count == int(fresh)


def test_activation_refuses_anonymous_access() -> None:
    calls: list[tuple[str, ...]] = []

    def execute(args: Sequence[str]) -> CommandResult:
        calls.append(tuple(args))
        body = '{"status":"ok"}' if args[-1].endswith("health") else "200"
        return CommandResult(tuple(args), 0, body, "", False)

    executor = Mock()
    executor.run.side_effect = execute
    with pytest.raises(RuntimeError, match="Anonymous"):
        installation.activate(executor, SITE.management_host, Mock())
    assert ("nginx", "-t") in calls
    assert not any("enable" in args for args in calls)
    assert all("sftp-manager-host.timer" not in args for args in calls)


def test_conflicting_files_are_never_replaced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(installation, "protected_path", Mock(return_value=SimpleNamespace(st_mode=0o644, st_gid=0)))
    monkeypatch.setattr(installation, "protected_text", Mock(return_value="local"))
    write = Mock()
    monkeypatch.setattr(installation, "atomic_write_text_file", write)
    with pytest.raises(ValueError, match="Conflicting"):
        installation.publish(NGINX, "new", 0o644)
    write.assert_not_called()


def test_apply_twice_preserves_secrets_and_skips_bootstrap(monkeypatch: pytest.MonkeyPatch) -> None:
    store: dict[str, tuple[str, int]] = {}
    files = release()
    digest = revision(SITE, files, {})
    engine = Mock()
    connection = Mock()
    connection.scalar.return_value = None
    from contextlib import nullcontext
    engine.connect.return_value = nullcontext(connection)
    engine.begin.return_value = nullcontext(connection)
    initialize = Mock()
    migrate = Mock()

    def inspect(path: str, **kwargs: object) -> SimpleNamespace | None:
        return SimpleNamespace(st_gid=0, st_mode=store[path][1]) if path in store else None

    def write(path: str, content: str, *, mode: int) -> None:
        assert path not in store
        store[path] = (content, mode)

    for module in (install, installation):
        monkeypatch.setattr(module, "protected_path", inspect)
        monkeypatch.setattr(module, "protected_text", lambda path: store[path][0])
    monkeypatch.setattr(installation, "atomic_write_text_file", write)
    monkeypatch.setattr(install, "protected_digest", lambda path: store[path][0])
    monkeypatch.setattr(install, "protected_files", Mock(return_value=[]))
    for name in ("deployment_url", "provision_directory", "checked", "identities", "verify_units",
                 "prepare_schema_roles", "verify_logins"):
        monkeypatch.setattr(install, name, Mock())
    monkeypatch.setattr(install, "getpass", Mock(return_value="initial temporary password"))
    monkeypatch.setattr(install, "build_engine", Mock(return_value=engine))
    monkeypatch.setattr(install, "roles_exist", Mock(side_effect=[False, True, False]))
    monkeypatch.setattr(install, "initialize", initialize)
    monkeypatch.setattr(install, "migrate", migrate)
    install.apply(SITE, Mock(), files, {}, digest)
    snapshot = store.copy()
    install.apply(SITE, Mock(), files, {}, digest)
    assert store == snapshot and NGINX not in store
    assert all(path in store for path in files if path != NGINX)
    assert initialize.call_count == migrate.call_count == 1
    with pytest.raises(ValueError, match="missing"):
        install.apply(SITE, Mock(), files, {}, digest)
