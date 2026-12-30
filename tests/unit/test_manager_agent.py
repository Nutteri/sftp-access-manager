"""Onboarding manager ownership and retired UID boundaries."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux import uid_reservations as ids
from sftp_access_manager.linux.executor import CommandFailedError, CommandResult
from sftp_access_manager.runtime import manager_agent as agent

ROOT = HostRoot("/srv/sftp/a")


@pytest.fixture
def records(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    data: dict[str, str] = {}
    monkeypatch.setattr(agent.managers, "receipts", lambda: data)
    monkeypatch.setattr(agent.managers, "save", Mock())
    monkeypatch.setattr(agent, "account", Mock(return_value=SimpleNamespace(uid=1100)))
    monkeypatch.setattr(agent, "local_targets", Mock(return_value=(991, ("alice",))))
    monkeypatch.setattr(agent, "retired", set)
    monkeypatch.setattr(agent, "manager_stamp", Mock(return_value="123:456"))
    return data


def test_mask_only_after_validation(records: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    check = Mock(side_effect=[False, True])
    monkeypatch.setattr(agent.managers, "verify_manager", check)
    run = Mock()
    monkeypatch.setattr(agent, "checked", run)
    agent.reconcile(Mock(), ROOT, "create", "alice", 1100)
    assert run.call_args.args[1] == ("systemctl", "mask", "user@1100.service")
    assert check.call_count == 2 and records == {"1100": f"alice:{ROOT.group}:123:456"}


def test_external_mask_preserved(records: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agent.managers, "verify_manager", Mock(return_value=True))
    monkeypatch.setattr(agent, "absent", Mock())
    monkeypatch.setattr(agent, "reserve", Mock())
    run = Mock()
    monkeypatch.setattr(agent, "checked", run)
    for operation in ("create", "verify", "release"):
        agent.reconcile(Mock(), ROOT, operation, "alice", 1100)
    assert not records
    run.assert_not_called()


@pytest.mark.parametrize("record", ["other", "alice:other:123:456", f"alice:{ROOT.group}:123:999"])
def test_assignment_or_mask_change_blocks_release(records: dict[str, str], record: str) -> None:
    records["1100"] = record
    runner = Mock()
    with pytest.raises(ValueError):
        agent.reconcile(runner, ROOT, "release", "alice", 1100)
    runner.run.assert_not_called()


def test_reassigned_uid_blocks_release(records: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    records["1100"] = "alice"
    monkeypatch.setattr(agent, "manager_masked", Mock(return_value=True))
    monkeypatch.setattr(agent, "protected_text", Mock(return_value="other:x:1100:900::/:/bin/bash"))
    with pytest.raises(ValueError, match="still present"):
        agent.reconcile(Mock(), ROOT, "release", "alice", 1100)


def test_reserved_uid_is_not_qualified(records: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agent, "retired", lambda: {1100})
    with pytest.raises(ValueError, match="Reserved"):
        agent.reconcile(Mock(), ROOT, "create", "alice", 1100)


def test_allocate_above_local_and_skip_reserved_and_nss(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ids, "retired", lambda: {1101})
    monkeypatch.setattr(ids, "protected_text", Mock(side_effect=[
        "UID_MIN 1000\nUID_MAX 60000", "local:x:1100:900::/:/bin/bash"]))
    missing = CommandFailedError(CommandResult(("getent",), 2, "", "", False))
    lookup = Mock(side_effect=["remote", missing])
    monkeypatch.setattr(ids, "checked", lookup)
    assert ids.allocation(Mock()) == ("--uid", "1103")
    assert lookup.call_args_list[0].args[1] == ("getent", "passwd", "1102")
