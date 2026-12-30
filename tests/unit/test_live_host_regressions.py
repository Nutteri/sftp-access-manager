"""Regression cases for the managed host acceptance findings."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, mock_open, patch

import pytest
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.config.settings import Settings
from sftp_access_manager.core.application_services import create_linux_inventory_service
from sftp_access_manager.core.deprovision import retirement_plan
from sftp_access_manager.core.drift import missing_user_item
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.models import ActionKind, ActionPlan
from sftp_access_manager.core.readiness import ReadinessStatus, SftpAccountReadinessService
from sftp_access_manager.database.models import Folder, User
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.linux import deprovision, executor
from sftp_access_manager.worker.dispatch import validate_current
from sftp_access_manager.worker.reconcile_job import persist_workflow_reconcile_job
from tests.unit.test_admin_management_api import factory

ROOT = HostRoot("/sftp/a")


@pytest.mark.parametrize("real", [True, False])
def test_default_jail_readiness_checks_real_metadata(real: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    inventory = create_linux_inventory_service(Settings(managed_host=True, enable_real_inventory=real))
    metadata = SimpleNamespace(file_type="directory", owner="root", group=ROOT.group, mode=0o750)
    filesystem = Mock(return_value=metadata)
    monkeypatch.setattr(inventory, "filesystem", filesystem)
    service = SftpAccountReadinessService(Mock(), inventory, managed_roots=(ROOT.path,))
    user = User(username="alice")
    assert service._managed_root_configured_check(user).status == ReadinessStatus.HEALTHY
    assert service._managed_root_inventory_check(user).status == ReadinessStatus.HEALTHY
    filesystem.assert_called_once_with(ROOT.path)
    metadata.group = "other"
    assert service._managed_root_inventory_check(user).status == ReadinessStatus.FAILED
    inventory.managed_host = False
    assert service._managed_root_configured_check(user).status == ReadinessStatus.FAILED


@pytest.mark.parametrize("with_folder", [False, True])
def test_reviewed_account_scope(factory: sessionmaker[Session], with_folder: bool) -> None:
    with factory.begin() as db:
        bind_worker(db, ROOT.path)
        folder = Folder(path="/sftp/a/inbox", owner="alice", group="uploads", mode=0o750)
        user = User(username="alice", sftp_root_folder=folder if with_folder else None)
        db.add_all([folder, user])
        db.flush()
        action = missing_user_item(user).suggested_planned_action
        assert action is not None
        _, records = persist_workflow_reconcile_job(
            db, managed_root=ROOT.path, payload={"managed_root": ROOT.path}, actor="admin",
            plan=ActionPlan(actions=(action,), dry_run=True))
        record, = records
        validate_current(db, record, ROOT.path)
        user.enabled = False
        with pytest.raises(ValueError, match="scope changed"):
            validate_current(db, record, ROOT.path)
        user.enabled = True
        user.sftp_root_folder = None if with_folder else folder
        db.flush()
        with pytest.raises(ValueError, match="scope changed"):
            validate_current(db, record, ROOT.path)


def test_only_dedicated_key_files_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(HostRoot, "keys", property(lambda _: tmp_path.as_posix()))
    key = Path(ROOT.key_file("alice"))
    key.parent.mkdir(parents=True)
    key.write_text("test")
    other = tmp_path / "bob"
    other.mkdir()
    extra = key.parent / "unexpected"
    extra.touch()

    def inspect(path: str, *, directory: bool, missing: bool = False) -> SimpleNamespace | None:
        node = Path(path)
        if missing and not node.exists():
            return None
        assert node.is_dir() == directory
        return SimpleNamespace(st_gid=0)

    monkeypatch.setattr(executor, "protected_path", inspect)
    monkeypatch.setattr(executor, "fsync_directory", Mock())
    with pytest.raises(PermissionError):
        executor.remove_account_keys(ROOT, "alice")
    assert key.exists()
    extra.unlink()
    executor.remove_account_keys(ROOT, "alice")
    executor.remove_account_keys(ROOT, "alice")
    assert list(tmp_path.iterdir()) == [other]


def test_delete_requires_expiry_and_successful_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    action, = retirement_plan(User(id="a", username="alice"), ActionKind.DELETE_USER,
                              1001, ROOT.path, "retire").actions
    runner = Mock()
    monkeypatch.setattr(deprovision, "_check_identity", Mock(return_value=True))
    expiry = Mock(side_effect=RuntimeError("active"))
    close = Mock()
    cleanup = Mock(side_effect=PermissionError("unsafe"))
    monkeypatch.setattr(deprovision, "_require_expiry", expiry)
    monkeypatch.setattr(deprovision, "disconnect_sftp_sessions", close)
    monkeypatch.setattr(deprovision, "remove_account_keys", cleanup)
    with pytest.raises(RuntimeError, match="active"):
        deprovision.apply_deprovision(action, runner, host_root=ROOT)
    close.assert_not_called()
    cleanup.assert_not_called()
    expiry.side_effect = None
    with pytest.raises(PermissionError):
        deprovision.apply_deprovision(action, runner, host_root=ROOT)
    close.assert_called_once_with(ROOT, "alice", 1001)
    cleanup.assert_called_once_with(ROOT, "alice")
    runner.run.assert_not_called()
    release = Mock()
    monkeypatch.setattr(deprovision, "request_manager", release)
    cleanup.side_effect = None
    runner.run.return_value = executor.CommandResult((), 0, "", "", False)
    deprovision.apply_deprovision(action, runner, host_root=ROOT)
    runner.run.assert_called_once_with(("userdel", "--", "alice"))
    release.assert_called_once_with(ROOT, "alice", 1001, "release")


def test_process_must_match_uid_jail_and_sshd(monkeypatch: pytest.MonkeyPatch) -> None:
    jail = Mock(return_value=True)
    monkeypatch.setattr(executor.os.path, "samefile", jail)
    binary = Mock(return_value="/usr/sbin/sshd")
    monkeypatch.setattr(executor.os, "readlink", binary)
    with patch("builtins.open", mock_open(read_data="Uid: 1001 1001 1001 1001\n")):
        assert not executor._session_matches(42, 1002, ROOT.path)
        assert executor._session_matches(42, 1001, ROOT.path)
        jail.return_value = False
        assert not executor._session_matches(42, 1001, ROOT.path)
        jail.return_value = True
        binary.return_value = "/usr/bin/other"
        with pytest.raises(RuntimeError, match="Unrecognized"):
            executor._session_matches(42, 1001, ROOT.path)


@pytest.mark.parametrize("reply", [b"", b"NO\n", b"OK\nx", b"OK\n"])
def test_reaper_confirmation(reply: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import stat
    from unittest.mock import MagicMock
    channel = MagicMock()
    channel.__enter__.return_value = channel
    channel.getsockopt.return_value = executor.struct.pack("iII", 1, 0, 0)
    monkeypatch.setattr(executor.socket, "SO_PEERCRED", 17, raising=False)
    monkeypatch.setattr(executor, "actual_label", lambda path: "system_u:object_r:sftpm_reaper_socket_t:s0")
    channel.makefile.return_value = io.BytesIO(reply)
    monkeypatch.setattr(executor.socket, "socket", Mock(return_value=channel))
    monkeypatch.setattr(executor.os, "lstat", Mock(return_value=SimpleNamespace(
        st_mode=stat.S_IFSOCK | 0o600, st_uid=0, st_gid=0)))
    if reply == b"OK\n":
        executor.disconnect_sftp_sessions(ROOT, "alice", 1001)
    else:
        with pytest.raises(RuntimeError):
            executor.disconnect_sftp_sessions(ROOT, "alice", 1001)


@pytest.mark.parametrize("expiry,due", [(None, False), ("2099-01-01", False), ("2020-01-01", True)])
def test_account_expiry_disconnect(expiry: str | None, due: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    from sftp_access_manager.core.models import PlannedAction

    monkeypatch.setattr(deprovision, "require_login", Mock())
    action = PlannedAction(ActionKind.SET_USER_EXPIRY, "expiry", {
        "username": "alice", "uid": 1001, "previous_expiry": None, "expires_on": expiry,
    })
    runner = Mock()
    runner.run.return_value = executor.CommandResult((), 0, "", "", False)
    monkeypatch.setattr(deprovision, "_check_identity", Mock(return_value=True))
    monkeypatch.setattr(deprovision, "_require_expiry", Mock())
    close = Mock()
    monkeypatch.setattr(deprovision, "disconnect_sftp_sessions", close)
    deprovision.apply_deprovision(action, runner, host_root=ROOT)
    assert close.called == due
