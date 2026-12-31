from collections.abc import Sequence
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.host_layout import HostRoot, host_roots
from sftp_access_manager.linux import host, host_accounts, sshd
from sftp_access_manager.linux.executor import CommandResult
from sftp_access_manager.linux.inventory import parse_stat
from sftp_access_manager.runtime import host_agent
from sftp_access_manager.runtime.worker import tick
from tests.unit.test_worker_queue import PROFILE, ROOT, calls, factory, seed

ROOT_A = HostRoot(ROOT)


@pytest.mark.parametrize("paths", [[], [ROOT, ROOT], [ROOT, ROOT + "/data"], ["/srv/a/../b"],
                                   ["/etc/ssh"], ["/srv/a %u"], ["/srv/a\nMatch all"]])
def test_unsafe_layout(paths: list[str]) -> None:
    with pytest.raises(ValueError):
        host_roots(paths)


def test_effective_policy() -> None:
    a, b = host_roots(["/sftp/b", ROOT])
    assert a.group != b.group and a.key_file("alice") != b.key_file("alice")
    assert a.path not in a.key_file("alice")
    assert sshd.render((a, b)).count("Match Group ") == 2
    output = "pubkeyacceptedalgorithms ssh-ed25519,rsa-sha2-512\nsubsystem sftp internal-sftp\nusepam yes\nstrictmodes yes\n" + "\n".join(
        k.lower() + " " + v for k, v in sshd.directives(a).items())
    executor = Mock()
    executor.run.return_value = CommandResult((), 0, output, "", False)
    sshd.verify_effective(executor, a, "alice")
    with pytest.raises(RuntimeError, match="ChrootDirectory"):
        sshd.verify_effective(executor, b, "alice")
    executor.run.return_value = CommandResult((), 0, output.replace("rsa-sha2-512", "rsa-sha2-512,ssh-rsa"), "", False)
    with pytest.raises(RuntimeError, match="SHA-1"):
        sshd.verify_effective(executor, a, "alice")
    assert parse_stat("/tmp/k\tregular empty file\troot\troot\t644\t0").file_type == "regular file"


def test_failed_policy_restores_before_reload(monkeypatch: pytest.MonkeyPatch) -> None:
    main, previous = "Include " + sshd.INCLUDE, sshd.HEADER + "\n"
    candidate = sshd.render((ROOT_A,))
    writes: dict[str, str] = {}
    events: list[str] = []

    def write(path: str, data: str, *, mode: int) -> None:
        assert mode == 0o600
        writes[path] = data

    def execute(args: Sequence[str]) -> CommandResult:
        if args[0] == "/usr/sbin/sshd":
            events.append("validate")
            if writes.get(sshd.INCLUDE) == candidate:
                raise RuntimeError("invalid candidate")
        if args[0] == "/usr/bin/systemctl":
            assert writes[sshd.INCLUDE] == previous and events[-1] == "validate"
            events.append("reload")
        return CommandResult(tuple(args), 0, "", "", False)

    monkeypatch.setattr(host, "snapshot", lambda: (main, previous))
    for name in ("deploy_roots", "group_id", "protected_path", "label"):
        monkeypatch.setattr(host, name, Mock(return_value=None))
    monkeypatch.setattr(host, "atomic_write_text_file", write)
    executor = Mock()
    executor.run.side_effect = execute
    with pytest.raises(ValueError, match="stale"):
        host.install_policy(executor, (ROOT_A,), {}, "stale")
    assert not writes and not events
    with pytest.raises(RuntimeError, match="invalid candidate"):
        host.install_policy(executor, (ROOT_A,), {}, sshd.revision(main, previous, candidate))
    assert writes[host.BACKUP] == previous
    assert events == ["validate", "validate", "validate", "reload"]


def test_local_account(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(host_accounts, "group_id", lambda executor, root: 500)
    executor = Mock()
    executor.run.return_value = CommandResult((), 0, "alice:x:1001:500::/:/sbin/nologin", "", False)
    assert host_accounts.account(executor, ROOT_A, "alice")
    executor.run.return_value = CommandResult((), 0, "alice:x:1001:501::/:/sbin/nologin", "", False)
    with pytest.raises(ValueError, match="outside"):
        host_accounts.account(executor, ROOT_A, "alice")
    with pytest.raises(ValueError):
        host_accounts.check_role(executor, "unmanaged", creating=False)


def test_fenced_handoff(factory: sessionmaker[Session], calls: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    profile = PROFILE.model_copy(update={"managed_host": True})
    seed(factory)
    monkeypatch.setattr(host_agent, "checked", Mock(return_value="Enforcing"))
    monkeypatch.setattr(host_agent, "jail_access", Mock())
    monkeypatch.setattr(host_agent, "verify_root", Mock())
    monkeypatch.setattr(host_agent, "local_targets", Mock(return_value=(500, ())))
    monkeypatch.setattr(host_agent, "group_id", Mock(return_value=500))
    monkeypatch.setattr(host_agent, "protected_path", Mock(return_value=SimpleNamespace(st_gid=500, st_mode=0o750)))
    monkeypatch.setattr(host_accounts, "check_role", Mock())
    monkeypatch.setattr("sftp_access_manager.linux.gid_reservations.allocate", Mock(return_value=1234))
    monkeypatch.setattr("sftp_access_manager.linux.group_retirement.lookup", Mock(return_value=1234))
    assert tick(factory, profile, "worker") == "idle"
    assert not calls
    with factory.begin() as db:
        assert host_agent.process(db, PROFILE) == "disabled"
        assert host_agent.process(db, profile) == "idle"
        token = host_agent.reserve_host(db, profile)
        assert token
    with factory.begin() as db:
        assert host_agent.reserve_host(db, profile) is None
        assert host_agent.process(db, profile, "other") == "idle"
        assert host_agent.process(db, profile, token) == "applied"
    with factory.begin() as db:
        assert host_agent.process(db, profile) == "idle"
    assert calls == ["managed_a"]

def test_jail_rejects_unexpected_acl() -> None:
    executor = Mock()
    normal = "user::rwx\ngroup::r-x\nother::---\n"
    executor.run.return_value = CommandResult((), 0, normal + "user:stranger:r-x", "", False)
    with pytest.raises(ValueError, match="ACL"):
        host.jail_access(executor, ROOT_A, initialize=True)
    assert executor.run.call_count == 1


def test_key_install_and_revocation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(host_accounts, "require_login", Mock())
    monkeypatch.setattr(host_accounts, "request_manager", Mock())
    disconnect = Mock()
    monkeypatch.setattr(host_accounts, "disconnect_sftp_sessions", disconnect)
    for name in ("account", "provision_directory", "label", "verify_effective", "require_mapping"):
        monkeypatch.setattr(host_accounts, name, Mock())
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    path = ROOT_A.key_file("alice")
    files: dict[str, str] = {}

    def write(target: str, data: str, *, mode: int) -> None:
        assert target == path and mode == 0o644
        files[target] = data

    monkeypatch.setattr(host_accounts, "atomic_write_text_file", write)
    monkeypatch.setattr(host_accounts, "protected_path", lambda name, **kwargs: files.get(name))
    monkeypatch.setattr(host_accounts, "protected_text", files.__getitem__)
    executor = Mock()
    for changed in (True, False):
        result = host_accounts.manage_key(executor, ROOT_A, "alice", target=None, keys=({"public_key": key},))
        assert result.changed is changed and files[path].strip() == key
    disconnect.assert_not_called()
    disconnect.side_effect = RuntimeError("session still active")
    with pytest.raises(RuntimeError, match="still active"):
        host_accounts.manage_key(executor, ROOT_A, "alice", target=None, remove=key)
    assert not files[path].strip()
    disconnect.side_effect = None
    result = host_accounts.manage_key(executor, ROOT_A, "alice", target=None, remove=key)
    assert not result.changed and disconnect.call_count == 2
    disconnect.assert_called_with(ROOT_A, "alice", host_accounts.account.return_value.uid)
