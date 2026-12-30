import json
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.errors.validation import ValidationError
from sftp_access_manager.linux import executor
from sftp_access_manager.runtime import session_reaper as reaper

ROOT = HostRoot("/srv/sftp/a")
REQUEST = json.dumps({"root": ROOT.path, "username": "alice"})
PROFILE = json.dumps({"roots": [ROOT.path]})


@pytest.mark.parametrize("request_text", [
    REQUEST[:-1] + ',"pid":4}', REQUEST[:-1] + ',"signal":9}', REQUEST[:-1] + ',"username":"bob"}',
    REQUEST.replace("alice", "bad/name"), REQUEST.replace("/sftp/a", "/sftp/b"), "[]",
])
def test_closed_request(request_text: str) -> None:
    with pytest.raises((ValueError, ValidationError)):
        reaper.parse_request(request_text, PROFILE)


def test_target_binding(monkeypatch: pytest.MonkeyPatch) -> None:
    data = {"/etc/passwd": "alice:x:1100:1200::/:/sbin/nologin",
            "/etc/group": ROOT.group + ":x:1200:",
            "/etc/selinux/targeted/seusers": f"%{ROOT.group}:sftpm_u:s0"}
    monkeypatch.setattr(reaper, "protected_text", data.__getitem__)
    monkeypatch.setattr(reaper, "protected_path", Mock(return_value=SimpleNamespace(st_gid=1200, st_mode=0o750)))
    assert reaper.resolve(*reaper.parse_request(REQUEST, PROFILE)) == reaper.Target(ROOT, "alice", 1100, 1200)
    data["/etc/passwd"] += "\nbob:x:1100:1200::/:/sbin/nologin"
    with pytest.raises(ValueError):
        reaper.resolve(ROOT, "alice")


def test_service_boundary() -> None:
    unit = Path("deploy/systemd/sftp-manager-reaper@.service").read_text()
    policy = Path("deploy/selinux/sftpm_reaper.cil").read_text()
    assert "BindReadOnlyPaths=/opt/sftp-manager/release/deploy/selinux/empty:/etc/pki" in unit
    assert {p.name for p in Path("deploy/selinux/empty").iterdir()} == {".keep"}
    assert "cert_t" not in policy
    assert "NoNewPrivileges=yes" in unit and "PrivateNetwork=yes" in unit
    assert "database-password" not in unit and "CAP_KILL CAP_SYS_PTRACE" in unit
    assert "unconfined_t" not in policy and "sftpm_services" not in policy
    assert "execute_no_trans" not in policy and "typepermissive" not in policy
    assert [line for line in policy.splitlines() if line.startswith("(allow sftpm_reaper_t ")
            and "(process (" in line and " signal" in line] == [
        "(allow sftpm_reaper_t sftpm_session_t (process (getattr ptrace signal)))"]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux PID descriptors")
@pytest.mark.parametrize("case", ["ok", "empty", "wrong_member", "changed", "timeout", "denied", "exited"])
def test_batch_uses_original_handles(monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    import select

    members = {} if case == "empty" else {31: "/a", 32: "/b"}
    scans = Mock(side_effect=[members, {} if case == "changed" else members, {}])
    close = Mock()
    send = Mock()
    if case == "denied":
        send.side_effect = PermissionError()
    check = Mock()
    if case == "wrong_member":
        check.side_effect = [None, ValueError()]
    poller = Mock()
    poller.poll.side_effect = [[], [(71, select.POLLIN)] if case == "exited" else [],
                               [(71, select.POLLIN), (72, select.POLLIN)]]
    with monkeypatch.context() as scoped:
        scoped.setattr(executor, "_reaper_candidates", scans)
        scoped.setattr(executor, "_confirm_member", check)
        scoped.setattr(executor.os, "pidfd_open", Mock(side_effect=[71, 72]))
        scoped.setattr(executor.os, "close", close)
        scoped.setattr(executor.signal, "pidfd_send_signal", send)
        scoped.setattr(select, "poll", Mock(return_value=poller))
        if case == "timeout":
            scoped.setattr(executor.time, "monotonic", Mock(side_effect=[0, 0, 6]))
        if case in {"ok", "empty"}:
            assert executor._terminate_batch(ROOT, 1100, 1200, lab=False, limit=float('inf'),
                                                       revalidate=Mock()) == len(members)
        else:
            with pytest.raises((ValueError, RuntimeError, PermissionError)):
                executor._terminate_batch(ROOT, 1100, 1200, lab=False, limit=float('inf'), revalidate=Mock())
    assert close.call_count == len(members)
    if case in {"empty", "wrong_member", "changed", "exited"}:
        send.assert_not_called()
    elif case != "denied":
        assert send.call_args_list == [call(71, executor.signal.SIGTERM), call(72, executor.signal.SIGTERM)]


@pytest.mark.parametrize("uid", [1101, "1100", True, None, 1100])
def test_socket_uid_fence(uid: object, monkeypatch: pytest.MonkeyPatch) -> None:
    raw = json.dumps({"username": "alice", "root": ROOT.path, "uid": uid})
    monkeypatch.setattr(reaper, "reaper_request", lambda: (raw, PROFILE, False))
    monkeypatch.setattr(reaper, "resolve", Mock(return_value=reaper.Target(ROOT, "alice", 1100, 1200)))
    terminate = Mock(return_value=2)
    monkeypatch.setattr(reaper, "terminate_managed_sessions", terminate)
    if uid == 1100:
        assert reaper.run() == 2
        terminate.assert_called_once()
    else:
        with pytest.raises(ValueError):
            reaper.run()
        terminate.assert_not_called()


def test_retired_session_authority() -> None:
    base = Path("deploy/selinux")
    assert not (base / "sftpm_session.cil").exists()
    assert "CapabilityBoundingSet=~CAP_KILL CAP_SYS_PTRACE" in (base / "active/host.conf").read_text().splitlines()
    for module in ("sftpm_active", "sftpm_services"):
        policy = (base / (module + ".cil")).read_text()
        assert "ptrace" not in policy and "unconfined_t" not in policy
        assert "(allow sftpm_provision_t domain " not in policy


@pytest.mark.parametrize("peer", [(5, 0, 0), (1, 1000, 0), (1, 0, 1000)])
def test_wrong_socket_peer_gets_no_account_data(monkeypatch: pytest.MonkeyPatch,
                                                peer: tuple[int, int, int]) -> None:
    from unittest.mock import MagicMock
    channel = MagicMock()
    channel.__enter__.return_value = channel
    channel.getsockopt.return_value = executor.struct.pack("iII", *peer)
    monkeypatch.setattr(executor.socket, "socket", Mock(return_value=channel))
    monkeypatch.setattr(executor.socket, "SO_PEERCRED", 17, raising=False)
    monkeypatch.setattr(executor, "verify_reaper_socket", Mock())
    with pytest.raises(PermissionError):
        executor.disconnect_sftp_sessions(ROOT, "alice", 1100)
    channel.sendall.assert_not_called()


@pytest.mark.parametrize("owner,group,mode,label", [
    (1000, 0, 0o600, "sftpm_reaper_socket_t"),
    (0, 1000, 0o600, "sftpm_reaper_socket_t"),
    (0, 0, 0o660, "sftpm_reaper_socket_t"),
    (0, 0, 0o600, "var_run_t"),
])
def test_socket_metadata(monkeypatch: pytest.MonkeyPatch, owner: int, group: int, mode: int, label: str) -> None:
    import stat
    info = SimpleNamespace(st_mode=stat.S_IFSOCK | mode, st_uid=owner, st_gid=group)
    monkeypatch.setattr(executor.os, "lstat", Mock(return_value=info))
    monkeypatch.setattr(executor, "actual_label", lambda path: "system_u:object_r:" + label + ":s0")
    with pytest.raises(PermissionError):
        executor.verify_reaper_socket()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux PID descriptors")
def test_reconnect_restarts_discovery(monkeypatch: pytest.MonkeyPatch) -> None:
    import select

    first, late = {31: "/a"}, {32: "/b"}
    scans = Mock(side_effect=[first, {}, first, first, {}, {}, late, late, {}, {}, {}, {}])
    poller = Mock()
    poller.poll.side_effect = lambda ms: [(71, select.POLLIN)] if ms else []
    send, close, check = Mock(), Mock(), Mock()
    with monkeypatch.context() as scoped:
        scoped.setattr(executor, "_reaper_candidates", scans)
        scoped.setattr(executor, "_confirm_member", check)
        scoped.setattr(executor.os, "pidfd_open", Mock(return_value=71))
        scoped.setattr(executor.os, "close", close)
        scoped.setattr(executor.signal, "pidfd_send_signal", send)
        scoped.setattr(select, "poll", Mock(return_value=poller))
        scoped.setattr(executor.time, "sleep", Mock())
        assert executor.terminate_managed_sessions(ROOT, 1100, 1200, lab=False, revalidate=Mock()) == 2
    assert scans.call_count == 12 and close.call_count == 3 and send.call_count == 2
    assert [c.args[0] for c in check.call_args_list] == [31, 31, 31, 32, 32]


def test_retry_limit_and_identity_fence(monkeypatch: pytest.MonkeyPatch) -> None:
    batch = Mock(side_effect=executor.SessionChurn())
    with monkeypatch.context() as scoped:
        scoped.setattr(executor, "_terminate_batch", batch)
        scoped.setattr(executor.time, "sleep", Mock())
        scoped.setattr(executor.time, "monotonic", Mock(side_effect=[0, 1, 2, 13]))
        with pytest.raises(executor.SessionChurn):
            executor.terminate_managed_sessions(ROOT, 1100, 1200, lab=False, revalidate=Mock())
    assert batch.call_count == 2
    batch.reset_mock()
    monkeypatch.setattr(executor, "_terminate_batch", batch)
    with pytest.raises(ValueError):
        executor.terminate_managed_sessions(ROOT, 1100, 1200, lab=False,
                                           revalidate=Mock(side_effect=[None, ValueError()]))
    batch.assert_called_once()


def test_reaper_diagnostic_is_redacted(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(reaper, "run", Mock(side_effect=executor.SessionChurn("private")))
    assert reaper.main() == 1
    log = capsys.readouterr()
    assert log.out == "NO\n" and log.err == "Session termination failed unstable-membership\n"
