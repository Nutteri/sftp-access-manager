"""Destructive command constraints and missing-host-account behavior."""

from collections.abc import Sequence

import pytest

from sftp_access_manager.core.deprovision import retirement_plan, validate_stage
from sftp_access_manager.core.models import ActionKind
from sftp_access_manager.database.models import User
from sftp_access_manager.linux.deprovision import apply_deprovision
from sftp_access_manager.linux.executor import (
    _expiry_days,
    USER_DELETION_COMMAND_ALLOWLIST,
    CommandFailedError,
    CommandNotAllowedError,
    CommandResult,
    RealCommandExecutor,
)


@pytest.mark.parametrize(("field", "expected"), [(b"", None), (b"1", 1), (b"20000", 20000)])
def test_local_expiry_field(field: bytes, expected: int | None) -> None:
    rows = [b"alice2:!:0:0:99999:7::42:\n", b"alice:!:0:0:99999:7::" + field + b":\n"]
    assert _expiry_days(rows, "alice") == expected


@pytest.mark.parametrize("field", [b"-1", b"0", b" 1", b"bad", b"1:2", b"99999999", b"\x00"])
def test_expiry_rejects_malformed_without_disclosure(field: bytes) -> None:
    with pytest.raises(ValueError) as error:
        _expiry_days([b"alice:sensitive:0:0:99999:7::" + field + b":\n"], "alice")
    assert "sensitive" not in str(error.value)


def test_missing_duplicate_and_unauthorized_expiry() -> None:
    with pytest.raises(ValueError):
        _expiry_days([], "alice")
    with pytest.raises(ValueError):
        _expiry_days([b"alice:!:0:0:99999:7::1:\n"] * 2, "alice")
    with pytest.raises(CommandNotAllowedError):
        RealCommandExecutor(enable_real_execution=True).account_expiry_days("alice")
    with pytest.raises(CommandNotAllowedError):
        RealCommandExecutor(allowed_commands=USER_DELETION_COMMAND_ALLOWLIST).account_expiry_days("alice")


class MissingAccount:
    def run(self, args: Sequence[str]) -> CommandResult:
        assert args[0] == "getent"
        raise CommandFailedError(CommandResult(tuple(args), 2, "", "", False))


@pytest.mark.parametrize("stage", [ActionKind.DISABLE_USER, ActionKind.DELETE_USER])
def test_unprovisioned_user_never_triggers_a_mutation(stage: ActionKind) -> None:
    user = User(id="u", username="alice")
    action, = retirement_plan(user, stage, None, "/sftp", "Offboarding").actions
    apply_deprovision(action, MissingAccount())
    action.parameters["uid"] = 1001
    with pytest.raises(CommandFailedError):
        apply_deprovision(action, MissingAccount())


@pytest.mark.parametrize("uid", [0, 999, 65534, 65535, True])
def test_protected_uid_is_never_planned(uid: int) -> None:
    with pytest.raises(ValueError, match="Protected"):
        retirement_plan(User(id="u", username="alice"), ActionKind.DELETE_USER, uid, "/sftp", "Removal")


def test_no_extra_parameters_or_unconfigured_scope() -> None:
    user = User(id="u", username="alice")
    action, = retirement_plan(user, ActionKind.DELETE_USER, 1001, "/sftp", "Removal").actions
    with pytest.raises(ValueError, match="managed root"):
        validate_stage(action, ("/other",))
    action.parameters["force"] = True
    with pytest.raises(ValueError, match="Unexpected"):
        validate_stage(action, ("/sftp",))


@pytest.mark.parametrize("args", [("userdel", "-r", "alice"), ("userdel", "-f", "alice"), ("chage", "-E", "0", "alice")])
def test_executor_rejects_unsafe_retirement_arguments(args: tuple[str, ...], monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("No real commands may run")

    monkeypatch.setattr("sftp_access_manager.linux.executor.subprocess.run", forbidden)
    executor = RealCommandExecutor(enable_real_execution=True, allowed_commands=USER_DELETION_COMMAND_ALLOWLIST)
    with pytest.raises(CommandNotAllowedError):
        executor.run(args)
