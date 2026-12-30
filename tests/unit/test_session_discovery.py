import json
import sys
from contextlib import nullcontext
from unittest.mock import Mock, mock_open

import pytest

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux import executor
from sftp_access_manager.linux.inventory import LinuxUserInventory
from sftp_access_manager.runtime import session_discovery as discovery
from sftp_access_manager.runtime.session_transition import CONTEXT

ROOT = HostRoot("/srv/sftp/a")
TARGET = LinuxUserInventory("alice", 1100, 1200, "", "/", "/sbin/nologin")
SERVICE = "/system.slice/sshd.service"
SCOPE = "/user.slice/user-1100.slice/session-55.scope"
MAPPING = f"%{ROOT.group}:sftpm_u:s0"
SITE = json.dumps(dict(database_host="localhost", database_admin="lab", management_host="manager.test",
                       portal_host="portal.test", roots=[ROOT.path], worker_root=ROOT.path))


@pytest.mark.parametrize("mapping", ["", MAPPING + "\n" + MAPPING, MAPPING + "\nalice:unconfined_u:s0",
                                      MAPPING.replace("sftpm_u", "user_u")])
def test_ambiguous_mappings(mapping: str) -> None:
    with pytest.raises(ValueError):
        discovery.verify_mapping(ROOT, "alice", mapping)


@pytest.mark.parametrize("fault", ["none", "context", "account", "wrong_root", "logind_changed", "missing_scope"])
def test_combined_snapshot(monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    monkeypatch.setattr(discovery, "verify_topology", Mock())
    registrations = [set() if fault == "missing_scope" else {SCOPE},
                     set() if fault == "logind_changed" else {SCOPE}]
    monkeypatch.setattr(discovery, "logind_scopes", Mock(side_effect=registrations))
    monkeypatch.setattr(discovery, "protected_text", Mock(side_effect=[SITE, MAPPING]))
    monkeypatch.setattr(discovery, "verify_target", Mock(side_effect=[TARGET, None if fault == "account" else TARGET]))
    members = {25: SERVICE, 26: SERVICE, 28: SCOPE, 29: SCOPE}
    monkeypatch.setattr(discovery, "pinned_session_members", Mock(return_value=nullcontext(members)))
    fields = {k: "0" * 16 for k in ("CapEff", "CapPrm", "CapInh", "CapAmb")}
    fields["Gid"] = "1200 1200 1200 1200"
    observe = Mock(return_value=("unconfined_t" if fault == "context" else CONTEXT, fields))
    monkeypatch.setattr(discovery, "observe_jailed_session", observe)
    if fault != "none":
        with pytest.raises((ValueError, RuntimeError)):
            discovery.discover(Mock(), HostRoot("/srv/sftp/b") if fault == "wrong_root" else ROOT, "alice")
        return
    assert discovery.discover(Mock(), ROOT, "alice") == discovery.Snapshot(2, 2)
    assert observe.call_count == 4


@pytest.mark.skipif(sys.platform != "linux", reason="Linux PID descriptors")
@pytest.mark.parametrize("fault", ["none", "move", "new", "exit", "changed_uid", "partial"])
def test_stable_membership(monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    import select

    before = {23: SCOPE}
    after = {**before, 25: SERVICE} if fault == "new" else before
    poller = Mock()
    poller.poll.return_value = [(99, select.POLLIN)] if fault == "exit" else []
    close = Mock()
    uid = [1100] * 4
    with monkeypatch.context() as scoped:
        scoped.setattr(executor, "_reaper_candidates", Mock(side_effect=[before, after]))
        scoped.setattr(executor, "_session_uids", Mock(side_effect=[
            uid, uid, [1101] * 4 if fault == "changed_uid" else [1101, 1100, 1101, 1101] if fault == "partial" else uid]))
        scoped.setattr(executor.os, "pidfd_open", Mock(return_value=99))
        scoped.setattr(executor.os, "close", close)
        scoped.setattr(select, "poll", Mock(return_value=poller))
        scoped.setattr("builtins.open", mock_open(read_data="0::" + (SERVICE if fault == "move" else SCOPE)))
        if fault == "none":
            with executor.pinned_session_members(1100) as members:
                assert members == {23: SCOPE}
                close.assert_not_called()
        else:
            with pytest.raises(RuntimeError), executor.pinned_session_members(1100):
                pass
    close.assert_called_once_with(99)
