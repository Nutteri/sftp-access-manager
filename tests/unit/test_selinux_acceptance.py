from datetime import UTC, datetime
from unittest.mock import Mock

import pytest

from sftp_access_manager.linux import selinux_audit as audit
from sftp_access_manager.linux.executor import CommandResult
from sftp_access_manager.runtime import selinux_acceptance as cli


def record(second: int, kind: str = "USER_CMD") -> bytes:
    return f"type={kind} msg=audit({second}.000:1): confidential nnp_transition\n".encode()


def test_window_inclusive_and_redacted() -> None:
    rows = [record(9, "AVC"), record(10, "USER_AVC"), record(11), record(12, "MAC_STATUS"),
            record(13, "SELINUX_ERR"), record(14)]
    assert audit.summarize(rows, 10, 13) == {
        "records": 4, "selinux_alerts": 2, "nnp_transition": 2, "interruptions": 1}


@pytest.mark.parametrize("rows", [[record(9), record(12)], [record(10), record(12)],
                                   [record(9), record(11)], [b"invalid"]])
def test_missing_evidence(rows: list[bytes]) -> None:
    with pytest.raises(ValueError):
        audit.summarize(rows, 10, 11)


@pytest.mark.parametrize("end", ["00:00:00", "01:00:01", "02:00:00", "invalid"])
def test_invalid_window(end: str) -> None:
    with pytest.raises(ValueError):
        cli.window("2026-01-01T00:00:00Z", f"2026-01-01T{end}Z", datetime(2026, 1, 1, 2, tzinfo=UTC))


@pytest.mark.parametrize("lost", [0, 1])
def test_audit_health(lost: int, monkeypatch: pytest.MonkeyPatch) -> None:
    ex = Mock()
    status = f"enabled 2\npid 42\nlost {lost}\nbacklog 0"
    ex.run.return_value = CommandResult(("auditctl", "-s"), 0, status, "", False)
    monkeypatch.setattr(audit, "local_audit_records", lambda start: [record(i) for i in range(9, 13)])
    if lost:
        with pytest.raises(RuntimeError):
            audit.audit_window(ex, 10, 11)
    else:
        assert audit.audit_window(ex, 10, 11)["selinux_alerts"] == 0


def test_error_redaction(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.argv", ["check", "--start", "2020-01-01T00:00:00Z",
                                     "--end", "2020-01-01T00:03:00Z"])
    monkeypatch.setattr(cli, "installation_environment", Mock(side_effect=ValueError("confidential")))
    assert cli.main() == 1
    assert "confidential" not in capsys.readouterr().out
