import sys
from unittest.mock import Mock, mock_open

import pytest

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux import executor
from sftp_access_manager.runtime import session_transition as probe


def status() -> dict[str, str]:
    return {"Gid": "1100\t1100\t1100\t1100",
            **{field: "0" * 16 for field in ("CapEff", "CapPrm", "CapAmb", "CapInh")}}


def test_expected_identity() -> None:
    probe.verify_identity(probe.CONTEXT, status(), 1100)


@pytest.mark.parametrize("field", ["CapEff", "CapPrm", "CapAmb", "CapInh", "Gid"])
def test_incomplete_or_privileged_child(field: str) -> None:
    fields = status()
    fields.pop(field)
    with pytest.raises(ValueError):
        probe.verify_identity(probe.CONTEXT, fields, 1100)
    fields[field] = "0000000000000001"
    with pytest.raises(ValueError):
        probe.verify_identity(probe.CONTEXT, fields, 1100)


@pytest.mark.parametrize("context", ["unconfined_u:unconfined_r:unconfined_t:s0",
                                     "system_u:system_r:sshd_t:s0", probe.CONTEXT + ":c1"])
def test_wrong_domain(context: str) -> None:
    with pytest.raises(ValueError):
        probe.verify_identity(context, status(), 1100)


def test_permissive_exception_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe, "checked", Mock(side_effect=["Enforcing", "sftpm_session_t\n"]))
    with pytest.raises(ValueError, match="Permissive"):
        probe.verify(Mock(), HostRoot("/srv/sftp/a"), "alice", 42)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux PID descriptors")
@pytest.mark.parametrize("change", ["none", "jail", "context", "exit"])
def test_pinned_observation(monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    import select

    close = Mock()
    with monkeypatch.context() as scoped:
        scoped.setattr(executor, "protected_path", Mock())
        scoped.setattr(executor.os, "pidfd_open", Mock(return_value=100))
        scoped.setattr(executor.os, "close", close)
        scoped.setattr(executor, "_session_matches", Mock(side_effect=[True, change != "jail"]))
        scoped.setattr(executor, "service_process_context", Mock(side_effect=[
            probe.CONTEXT, "other" if change == "context" else probe.CONTEXT]))
        scoped.setattr("builtins.open", mock_open(read_data="".join(f"{k}: {v}\n" for k, v in status().items())))
        poller = Mock()
        poller.poll.return_value = [(100, select.POLLIN)] if change == "exit" else []
        scoped.setattr(select, "poll", Mock(return_value=poller))
        if change == "none":
            assert executor.observe_jailed_session(42, 1100, HostRoot("/srv/sftp/a")) == (probe.CONTEXT, status())
        else:
            with pytest.raises(RuntimeError):
                executor.observe_jailed_session(42, 1100, HostRoot("/srv/sftp/a"))
    close.assert_called_once_with(100)
