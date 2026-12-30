from types import SimpleNamespace
from unittest.mock import Mock, mock_open

import pytest

from sftp_access_manager.linux import executor
from sftp_access_manager.runtime import session_topology as topology

LISTEN = 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=41,fd=3))'
SCOPE = "/user.slice/user-1100.slice/session-55.scope"
SERVICE = "/system.slice/sshd.service"


def test_dual_stack_one_owner() -> None:
    topology.verify_listeners(LISTEN + "\n" + LISTEN.replace("0.0.0.0", "[::]"), 41)


@pytest.mark.parametrize("line", [
    "", "bad", LISTEN.replace("22", "2222"), LISTEN.replace("sshd", "systemd"),
    LISTEN.replace("pid=41", "pid=42"), LISTEN + "\n" + LISTEN.replace(":22", ":2022"),
    LISTEN.split("users:")[0],
])
def test_unverified_listener(line: str) -> None:
    with pytest.raises(ValueError):
        topology.verify_listeners(line, 41)


def test_listener_restart(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(topology, "verify_session_visibility", Mock())
    monkeypatch.setattr(topology, "protected_text", Mock(return_value="cpu pids"))
    monkeypatch.setattr(topology, "listener_pid", Mock(side_effect=[41, 42]))
    monkeypatch.setattr(topology, "checked", Mock(side_effect=["active", LISTEN]))
    with pytest.raises(ValueError, match="restarted"):
        topology.verify_topology(Mock())


@pytest.mark.parametrize("change", ["", "Service=login", "Scope=other", "Leader=44", "State=closing", "User=1000"])
def test_registered_logind_membership(change: str, monkeypatch: pytest.MonkeyPatch) -> None:
    props = dict(Service="sshd", Scope="session-55.scope", Leader="43", State="active", Class="user", User="1100")
    if change:
        key, value = change.split("=")
        props[key] = value
    monkeypatch.setattr(topology, "checked", Mock(side_effect=[
        "54 1000 other\n55 1100 alice", "\n".join(k + "=" + v for k, v in props.items())]))
    monkeypatch.setattr(topology, "protected_text", Mock(return_value="43\n45"))
    if change:
        with pytest.raises(ValueError):
            topology.logind_scopes(Mock(), 1100)
    else:
        assert topology.logind_scopes(Mock(), 1100) == {SCOPE}


@pytest.mark.parametrize("options", ["hidepid=2", "hidepid=invisible", "hidepid=ptraceable"])
def test_hidden_processes_refused(options: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(executor, "actual_label", lambda path: "system_u:system_r:init_t:s0")
    data = "1 0 0:1 / /proc rw - proc proc rw," + options
    monkeypatch.setattr("builtins.open", mock_open(read_data=data))
    with pytest.raises(RuntimeError, match="visibility"):
        executor.verify_session_visibility()


@pytest.mark.parametrize("fault", ["none", "wrong_domain", "partial", "nondumpable", "hidden"])
def test_independent_proc_census(monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    monkeypatch.setattr(executor, "verify_session_visibility", Mock())
    monkeypatch.setattr(executor.os, "listdir", Mock(return_value=["self", "45", "46"]))
    owners = {"/proc/45": 0 if fault == "nondumpable" else 1100, "/proc/46": 1000}
    labels = {"/proc/45": "sshd_t" if fault == "wrong_domain" else "sftpm_session_t", "/proc/46": "init_t"}
    monkeypatch.setattr(executor, "actual_label", lambda path: "system_u:system_r:" + labels[path] + ":s0")
    ids = Mock(return_value=[0, 1100, 1100, 1100] if fault == "partial" else [1100] * 4)
    monkeypatch.setattr(executor, "_session_uids", ids)

    def metadata(path: str, *, follow_symlinks: bool) -> SimpleNamespace:
        if fault == "hidden":
            raise PermissionError()
        assert not follow_symlinks
        return SimpleNamespace(st_uid=owners[path])

    with monkeypatch.context() as scoped:
        scoped.setattr(executor.os, "stat", metadata)
        if fault == "none":
            assert executor._visible_targets(1100) == {45}
            ids.assert_called_once_with(45)
        else:
            with pytest.raises((RuntimeError, PermissionError)):
                executor._visible_targets(1100)


@pytest.mark.parametrize("targets", [{45, 99}, {99}, set()])
def test_missing_or_unresolved_scope(monkeypatch: pytest.MonkeyPatch, targets: set[int]) -> None:
    monkeypatch.setattr(executor, "session_candidates", Mock(return_value={1: SERVICE, 45: SCOPE}))
    monkeypatch.setattr(executor, "_visible_targets", Mock(return_value=targets))
    with pytest.raises(RuntimeError):
        executor._reaper_candidates(1100, False)
