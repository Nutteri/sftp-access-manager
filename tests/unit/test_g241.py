from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from sftp_access_manager.runtime import service_domains as domains, worker_readiness as ready
from sftp_access_manager.runtime.profiles import WorkerProfile


def test_generation_rejects_dead_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ready, "checked", Mock(return_value="ActiveState=activating\nResult=success"))
    with pytest.raises(RuntimeError, match="unavailable"):
        ready.generation(Mock(), "worker")


@pytest.mark.parametrize("outcome", ["healthy", "stale", "restarted", "switched", "stopped", "missing"])
def test_worker_progress(monkeypatch: pytest.MonkeyPatch, outcome: str) -> None:
    base = datetime(2026, 1, 1)
    db = Mock()
    first = SimpleNamespace(heartbeat_at=base, instance="a", state="disabled")
    second = SimpleNamespace(heartbeat_at=base + timedelta(seconds=1), instance="a", state="disabled")
    if outcome == "switched":
        second.instance = "b"
    if outcome == "stopped":
        second.state = "stopped"
    db.execute.return_value.one_or_none.side_effect = [
        first, {"missing": None, "stale": first}.get(outcome, second)]
    monkeypatch.setattr(ready, "sleep", Mock())
    monkeypatch.setattr(ready, "monotonic", Mock(side_effect=[0, 1, 2, 100]))
    monkeypatch.setattr(ready, "clock", Mock(side_effect=[base, base, base + timedelta(seconds=2)]))
    monkeypatch.setattr(ready, "generation", Mock(side_effect=["a", "a", "b" if outcome == "restarted" else "a"]))
    profile = WorkerProfile(database_host="db.test", managed_root="/srv/sftp/a")
    if outcome == "healthy":
        ready.wait_for_progress(Mock(), "worker", db, profile)
    else:
        with pytest.raises(RuntimeError):
            ready.wait_for_progress(Mock(), "worker", db, profile)


@pytest.mark.parametrize("transition", ["gone", "starting", "wrong", "stuck"])
def test_scheduler_transition(monkeypatch: pytest.MonkeyPatch, transition: str) -> None:
    label = domains.context("scheduler", "active")
    props = ("User=sftpm-scheduler\nResult=success\nNoNewPrivileges=yes\nSELinuxContext=" + label +
             "\nEnvironment=SFTPM_DOMAIN_PROFILE=active SYSTEMD_BYPASS_USERDB=1 SYSTEMD_NSS_DYNAMIC_BYPASS=1\n")
    running = props + "MainPID=20\nActiveState=activating"
    stopped = props + "MainPID=0\nActiveState=inactive"
    check = Mock(return_value=running) if transition == "stuck" else Mock(side_effect=[running, stopped])
    monkeypatch.setattr(domains, "checked", check)
    monkeypatch.setattr(domains, "sleep", Mock())
    process = Mock(return_value="system_u:system_r:init_t:s0")
    if transition == "wrong":
        process.return_value = "system_u:system_r:unconfined_t:s0"
    if transition == "gone":
        process.side_effect = ProcessLookupError
    monkeypatch.setattr(domains, "service_process_context", process)
    if transition in {"wrong", "stuck"}:
        with pytest.raises(ValueError):
            domains.verify_unit(Mock(), "scheduler", "active")
        assert check.call_count == (1 if transition == "wrong" else 12)
    else:
        domains.verify_unit(Mock(), "scheduler", "active")
        assert check.call_count == 2


def test_bootstrap_labels(monkeypatch: pytest.MonkeyPatch) -> None:
    from deploy import bootstrap
    protect = Mock()
    monkeypatch.setattr(bootstrap, "protected_path", protect)
    runner = Mock()
    bootstrap.restore_runtime(runner)
    assert runner.run.call_args_list == [
        call(("restorecon", "-R", bootstrap.VENV)),
        call(("matchpathcon", "-V", bootstrap.PYTHON, bootstrap.VENV + "/lib"))]
    protect.side_effect = PermissionError
    with pytest.raises(PermissionError):
        bootstrap.restore_runtime(runner)
    assert runner.run.call_count == 2


def test_minimal_parents(monkeypatch: pytest.MonkeyPatch) -> None:
    from sftp_access_manager.runtime import install
    create, restore = Mock(), Mock()
    monkeypatch.setattr(install, "provision_directory", create)
    monkeypatch.setattr(install, "checked", restore)
    monkeypatch.setattr(install, "protected_path", Mock(side_effect=[True, True, None, True, True] * 2))
    runner = Mock()
    install.installation_parents(runner, create=False)
    create.assert_not_called()
    install.installation_parents(runner, create=True)
    create.assert_called_once_with("/etc/sysusers.d", 0, 0o755)
    restore.assert_called_once_with(runner, ("restorecon", "/etc/sysusers.d"))
    create.reset_mock()
    monkeypatch.setattr(install, "protected_path", Mock(side_effect=[True, True, None, PermissionError]))
    with pytest.raises(PermissionError):
        install.installation_parents(runner, create=True)
    create.assert_not_called()


def test_retirement_required() -> None:
    from sftp_access_manager.runtime.install_db import verify_retirement
    connection = Mock()
    connection.scalar.return_value = True
    with pytest.raises(ValueError, match="Retire"):
        verify_retirement(connection, "deploy")
    connection.scalar.return_value = False
    verify_retirement(connection, "deploy")


def test_failed_readiness_prevents_enable(monkeypatch: pytest.MonkeyPatch) -> None:
    from sftp_access_manager.linux import installation
    commands = Mock()
    monkeypatch.setattr(installation, "checked", commands)
    monkeypatch.setattr(installation, "health", Mock())
    with pytest.raises(RuntimeError, match="heartbeat"):
        installation.activate(Mock(), "lab.example.test", Mock(side_effect=RuntimeError("heartbeat")))
    assert all("enable" not in invocation.args[1] for invocation in commands.call_args_list)
