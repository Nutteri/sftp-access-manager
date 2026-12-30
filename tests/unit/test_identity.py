"""Unit tests for controlled Linux user creation."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
import subprocess

import pytest

from sftp_access_manager.linux import executor
from sftp_access_manager.linux.executor import (
    CommandFailedError,
    CommandNotAllowedError,
    CommandResult,
    DryRunCommandExecutor,
    RealCommandExecutor,
    USER_CREATION_COMMAND_ALLOWLIST,
)
from sftp_access_manager.linux.identity import UserManagementError, UserPermissionError, ensure_user


@dataclass
class MemoryAudit:
    """User audit test double."""

    events: list[dict[str, object]] = field(default_factory=list)

    def user_creation_planned(self, *, actor: str, username: str, dry_run: bool) -> object:
        self.events.append(
            {
                "action": "user_creation_planned",
                "actor": actor,
                "username": username,
                "dry_run": dry_run,
            }
        )
        return object()

    def user_creation_executed(
        self,
        *,
        actor: str,
        username: str,
        dry_run: bool,
        result: str,
        command: Sequence[str],
    ) -> object:
        self.events.append(
            {
                "action": "user_creation_executed",
                "actor": actor,
                "username": username,
                "dry_run": dry_run,
                "result": result,
                "command": tuple(command),
            }
        )
        return object()


class ExistingUserExecutor:
    """Executor that reports the user exists before useradd."""

    enable_real_execution = True

    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        assert command == ("getent", "passwd", "alice")
        return CommandResult(
            args=command,
            returncode=0,
            stdout="alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            stderr="",
            dry_run=False,
        )


class MissingThenPermissionDeniedExecutor:
    """Executor that reports missing user and permission denied on useradd."""

    enable_real_execution = True

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        if command == ("getent", "passwd", "alice"):
            raise CommandFailedError(
                CommandResult(args=command, returncode=2, stdout="", stderr="", dry_run=False)
            )
        if command == ("useradd", "--shell", "/sbin/nologin", "--no-create-home", "alice"):
            raise CommandFailedError(
                CommandResult(
                    args=command,
                    returncode=10,
                    stdout="",
                    stderr="useradd: cannot lock /etc/passwd; try again later.\n",
                    dry_run=False,
                )
            )
        raise AssertionError(f"unexpected command: {command}")


def test_ensure_user_dry_run_renders_useradd_without_real_execution() -> None:
    audit = MemoryAudit()

    result = ensure_user("alice", executor=DryRunCommandExecutor(), actor="admin", audit=audit)

    assert result.username == "alice"
    assert result.command == ("useradd", "--shell", "/sbin/nologin", "--no-create-home", "alice")
    assert result.command_result == CommandResult(
        args=("useradd", "--shell", "/sbin/nologin", "--no-create-home", "alice"),
        returncode=0,
        stdout="DRY RUN: useradd --shell /sbin/nologin --no-create-home alice",
        stderr="",
    )
    assert result.created is False
    assert result.already_exists is False
    assert audit.events[-1]["result"] == "planned"


def test_ensure_user_supports_optional_shell_home_and_create_home() -> None:
    result = ensure_user(
        "alice",
        executor=DryRunCommandExecutor(),
        shell="/usr/sbin/nologin",
        home="/srv/sftp/alice",
        create_home=True,
    )

    assert result.command == (
        "useradd",
        "--shell",
        "/usr/sbin/nologin",
        "--home-dir",
        "/srv/sftp/alice",
        "--create-home",
        "alice",
    )


@pytest.mark.parametrize("username", ["Alice", "root", "bad user", "-bad"])
def test_ensure_user_rejects_invalid_usernames(username: str) -> None:
    with pytest.raises(UserManagementError):
        ensure_user(username, executor=DryRunCommandExecutor())


def test_ensure_user_rejects_invalid_shell_and_home_paths() -> None:
    with pytest.raises(UserManagementError, match="shell"):
        ensure_user("alice", executor=DryRunCommandExecutor(), shell="nologin")
    with pytest.raises(UserManagementError, match="home"):
        ensure_user("alice", executor=DryRunCommandExecutor(), home="relative/home")


def test_real_executor_default_allowlist_rejects_useradd() -> None:
    real_executor = RealCommandExecutor(enable_real_execution=True)

    with pytest.raises(CommandNotAllowedError, match="useradd"):
        real_executor.run(["useradd", "alice"])


def test_real_ensure_user_requires_user_creation_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        assert shell is False
        if args == ["getent", "passwd", "alice"]:
            return subprocess.CompletedProcess(args=args, returncode=2, stdout="", stderr="")
        assert args == ["useradd", "--shell", "/sbin/nologin", "--no-create-home", "alice"]
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    result = ensure_user(
        "alice",
        executor=RealCommandExecutor(
            enable_real_execution=True,
            allowed_commands=USER_CREATION_COMMAND_ALLOWLIST,
        ),
    )

    assert result.created is True
    assert result.already_exists is False
    assert result.command_result.dry_run is False
    assert calls == [
        ["getent", "passwd", "alice"],
        ["useradd", "--shell", "/sbin/nologin", "--no-create-home", "alice"],
    ]


def test_ensure_user_skips_useradd_when_user_already_exists() -> None:
    executor = ExistingUserExecutor()
    audit = MemoryAudit()

    result = ensure_user("alice", executor=executor, actor="worker", audit=audit)

    assert result.created is False
    assert result.already_exists is True
    assert result.command == ("getent", "passwd", "alice")
    assert executor.commands == [("getent", "passwd", "alice")]
    assert audit.events[-1]["result"] == "already_exists"


def test_ensure_user_reports_permission_failure_clearly() -> None:
    with pytest.raises(UserPermissionError, match="sudo is not supported yet"):
        ensure_user("alice", executor=MissingThenPermissionDeniedExecutor())
