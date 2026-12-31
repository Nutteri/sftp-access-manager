from unittest.mock import Mock, patch

import pytest

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux import runtime_labels as labels
from sftp_access_manager.linux.executor import CommandResult, RealCommandExecutor
from sftp_access_manager.worker.runtime_policy import Cap, ScopedWorkerExecutor

ROOT = HostRoot("/srv/sftp/a")
TARGET = ROOT.path + "/inbox/files"


def respond(command: tuple[str, ...]) -> CommandResult:
    types = {"/srv/sftp": "home_root_t", ROOT.path: "user_home_dir_t"}
    kind = types.get(command[-1], "user_home_t")
    output = "Enforcing" if command[0] == "getenforce" else f"system_u:object_r:{kind}:s0"
    return CommandResult(command, 0, output, "", False)


@pytest.mark.parametrize("path", [ROOT.path, "/srv/sftp/b/data", TARGET + "/..", TARGET + "//x"])
def test_scope(path: str) -> None:
    ex = Mock()
    with pytest.raises(ValueError):
        labels.verify_data(ex, ROOT, path, creating=True)
    ex.run.assert_not_called()


def test_guard_before_and_after_creation(monkeypatch: pytest.MonkeyPatch) -> None:
    worker = ScopedWorkerExecutor(ROOT.path, frozenset({Cap.FILESYSTEM_CREATE_DIRECTORY}), managed_host=True)
    worker._directory = Mock()
    checks = Mock()
    checks.run.side_effect = respond
    worker.labels = checks
    with patch.object(RealCommandExecutor, "run") as mutation:
        monkeypatch.setattr(labels, "directory_present", lambda p: True)
        worker.run(("mkdir", "-p", TARGET))
        mutation.assert_called_once()
    commands = [c.args[0] for c in checks.run.call_args_list]
    assert commands.count(("matchpathcon", "-V", TARGET)) == 2
    assert commands.count(("matchpathcon", "-V", ROOT.path + "/inbox")) == 2


@pytest.mark.parametrize("fault", ["disabled", "mapping", "actual", "missing"])
def test_guard_rejects_before_acl(fault: str, monkeypatch: pytest.MonkeyPatch) -> None:
    worker = ScopedWorkerExecutor(ROOT.path, frozenset({Cap.ACL_MODIFY_ACCESS}), managed_host=True)
    monkeypatch.setattr(labels, "directory_present", lambda p: p != TARGET or fault != "missing")

    def run(command: tuple[str, ...]) -> CommandResult:
        if fault == "disabled" and command[0] == "getenforce":
            return CommandResult(command, 0, "Permissive", "", False)
        if command[-1] == ROOT.path + "/inbox":
            if fault == "mapping" and command[1] == "-n":
                return CommandResult(command, 0, "u:r:var_t:s0", "", False)
            if fault == "actual" and command[1] == "-V":
                return CommandResult(command, 1, "", "", False)
        return respond(command)

    worker._directory = Mock()
    worker.labels = Mock(run=run)
    with patch.object(RealCommandExecutor, "run") as mutation, pytest.raises((ValueError, RuntimeError)):
        worker.run(("setfacl", "-m", "g:example:r-x", TARGET))
    mutation.assert_not_called()
