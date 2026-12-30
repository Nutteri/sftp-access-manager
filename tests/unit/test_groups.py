"""Unit tests for controlled Linux group creation."""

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
    GROUP_CREATION_COMMAND_ALLOWLIST,
    GROUP_MEMBERSHIP_COMMAND_ALLOWLIST,
    RealCommandExecutor,
)
from sftp_access_manager.linux.groups import (
    GroupManagementError,
    GroupPermissionError,
    ensure_group,
    ensure_group_membership,
    remove_group_membership,
)


@dataclass
class MemoryAudit:
    """Group audit test double."""

    events: list[dict[str, object]] = field(default_factory=list)

    def group_creation_planned(self, *, actor: str, group_name: str, dry_run: bool) -> object:
        self.events.append(
            {
                "action": "group_creation_planned",
                "actor": actor,
                "group_name": group_name,
                "dry_run": dry_run,
            }
        )
        return object()

    def group_creation_executed(
        self,
        *,
        actor: str,
        group_name: str,
        dry_run: bool,
        result: str,
        command: Sequence[str],
    ) -> object:
        self.events.append(
            {
                "action": "group_creation_executed",
                "actor": actor,
                "group_name": group_name,
                "dry_run": dry_run,
                "result": result,
                "command": tuple(command),
            }
        )
        return object()

    def group_membership_planned(
        self,
        *,
        actor: str,
        username: str,
        group_name: str,
        dry_run: bool,
    ) -> object:
        self.events.append(
            {
                "action": "group_membership_planned",
                "actor": actor,
                "username": username,
                "group_name": group_name,
                "dry_run": dry_run,
            }
        )
        return object()

    def group_membership_executed(
        self,
        *,
        actor: str,
        username: str,
        group_name: str,
        dry_run: bool,
        result: str,
        command: Sequence[str],
    ) -> object:
        self.events.append(
            {
                "action": "group_membership_executed",
                "actor": actor,
                "username": username,
                "group_name": group_name,
                "dry_run": dry_run,
                "result": result,
                "command": tuple(command),
            }
        )
        return object()

    def group_membership_removal_planned(
        self,
        *,
        actor: str,
        username: str,
        group_name: str,
        dry_run: bool,
    ) -> object:
        self.events.append(
            {
                "action": "group_membership_removal_planned",
                "actor": actor,
                "username": username,
                "group_name": group_name,
                "dry_run": dry_run,
            }
        )
        return object()

    def group_membership_removal_executed(
        self,
        *,
        actor: str,
        username: str,
        group_name: str,
        dry_run: bool,
        result: str,
        command: Sequence[str],
    ) -> object:
        self.events.append(
            {
                "action": "group_membership_removal_executed",
                "actor": actor,
                "username": username,
                "group_name": group_name,
                "dry_run": dry_run,
                "result": result,
                "command": tuple(command),
            }
        )
        return object()


class DuplicateGroupExecutor:
    """Executor that simulates groupadd reporting an existing group."""

    enable_real_execution = True

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        raise CommandFailedError(
            CommandResult(
                args=command,
                returncode=9,
                stdout="",
                stderr="groupadd: group 'sftp_customer_a_upload' already exists\n",
                dry_run=False,
            )
        )


class ExistingGroupExecutor:
    """Executor that reports the group exists before groupadd."""

    enable_real_execution = True

    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        assert command == ("getent", "group", "sftp_customer_a_upload")
        return CommandResult(
            args=command,
            returncode=0,
            stdout="sftp_customer_a_upload:x:2000:\n",
            stderr="",
            dry_run=False,
        )


class MissingThenPermissionDeniedExecutor:
    """Executor that reports missing group and permission denied on groupadd."""

    enable_real_execution = True

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        if command == ("getent", "group", "sftp_customer_a_upload"):
            raise CommandFailedError(
                CommandResult(args=command, returncode=2, stdout="", stderr="", dry_run=False)
            )
        if command == ("groupadd", "sftp_customer_a_upload"):
            raise CommandFailedError(
                CommandResult(
                    args=command,
                    returncode=10,
                    stdout="",
                    stderr="groupadd: cannot lock /etc/group; try again later.\n",
                    dry_run=False,
                )
            )
        raise AssertionError(f"unexpected command: {command}")


class ExistingMembershipExecutor:
    """Executor that reports user, group, and existing membership."""

    enable_real_execution = True

    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        outputs = {
            ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:alice\n",
            ("id", "-nG", "alice"): "alice sftp_customer_a_upload\n",
        }
        if command not in outputs:
            raise AssertionError(f"unexpected command: {command}")
        return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)


class MissingPreflightExecutor:
    """Executor that reports one missing preflight entity."""

    enable_real_execution = True

    def __init__(self, missing_command: tuple[str, ...]) -> None:
        self.missing_command = missing_command

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        if command == self.missing_command:
            raise CommandFailedError(CommandResult(args=command, returncode=2, stdout="", stderr="", dry_run=False))
        outputs = {
            ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("id", "-nG", "alice"): "alice\n",
        }
        return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)


class MembershipPermissionDeniedExecutor:
    """Executor that reports missing membership and permission denied on usermod."""

    enable_real_execution = True

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        outputs = {
            ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("id", "-nG", "alice"): "alice\n",
        }
        if command in outputs:
            return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)
        if command == ("usermod", "-aG", "sftp_customer_a_upload", "alice"):
            raise CommandFailedError(
                CommandResult(
                    args=command,
                    returncode=10,
                    stdout="",
                    stderr="usermod: Permission denied.\n",
                    dry_run=False,
                )
            )
        raise AssertionError(f"unexpected command: {command}")


class RemovalPermissionDeniedExecutor:
    """Executor that reports removable membership and permission denied on gpasswd."""

    enable_real_execution = True

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        outputs = {
            ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:alice\n",
            ("id", "-nG", "alice"): "alice sftp_customer_a_upload\n",
        }
        if command in outputs:
            return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)
        if command == ("gpasswd", "-d", "alice", "sftp_customer_a_upload"):
            raise CommandFailedError(
                CommandResult(
                    args=command,
                    returncode=10,
                    stdout="",
                    stderr="gpasswd: Permission denied.\n",
                    dry_run=False,
                )
            )
        raise AssertionError(f"unexpected command: {command}")


class RemovableMembershipExecutor:
    """Executor that reports user, group, and removable membership."""

    enable_real_execution = True

    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []
        self.members = {"alice"}

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        if command == ("getent", "passwd", "alice"):
            return CommandResult(args=command, returncode=0, stdout="alice:x:1001:1001::/home/alice:/sbin/nologin\n", stderr="", dry_run=False)
        if command == ("getent", "group", "sftp_customer_a_upload"):
            return CommandResult(args=command, returncode=0, stdout=f"sftp_customer_a_upload:x:2000:{','.join(sorted(self.members))}\n", stderr="", dry_run=False)
        if command == ("id", "-nG", "alice"):
            groups = ["alice"]
            if "alice" in self.members:
                groups.append("sftp_customer_a_upload")
            return CommandResult(args=command, returncode=0, stdout=" ".join(groups) + "\n", stderr="", dry_run=False)
        if command == ("gpasswd", "-d", "alice", "sftp_customer_a_upload"):
            self.members.discard("alice")
            return CommandResult(args=command, returncode=0, stdout="", stderr="", dry_run=False)
        raise AssertionError(f"unexpected command: {command}")


def test_ensure_group_dry_run_renders_groupadd_without_real_execution() -> None:
    audit = MemoryAudit()

    result = ensure_group(
        "sftp_customer_a_upload",
        executor=DryRunCommandExecutor(),
        actor="admin",
        audit=audit,
    )

    assert result.group_name == "sftp_customer_a_upload"
    assert result.command == ("groupadd", "sftp_customer_a_upload")
    assert result.command_result == CommandResult(
        args=("groupadd", "sftp_customer_a_upload"),
        returncode=0,
        stdout="DRY RUN: groupadd sftp_customer_a_upload",
        stderr="",
    )
    assert result.created is False
    assert result.already_exists is False
    assert audit.events == [
        {
            "action": "group_creation_planned",
            "actor": "admin",
            "group_name": "sftp_customer_a_upload",
            "dry_run": True,
        },
        {
            "action": "group_creation_executed",
            "actor": "admin",
            "group_name": "sftp_customer_a_upload",
            "dry_run": True,
            "result": "planned",
            "command": ("groupadd", "sftp_customer_a_upload"),
        },
    ]


@pytest.mark.parametrize("group_name", ["Root", "root", "bad group", "-bad"])
def test_ensure_group_rejects_invalid_group_names(group_name: str) -> None:
    with pytest.raises(GroupManagementError):
        ensure_group(group_name, executor=DryRunCommandExecutor())


def test_real_executor_default_allowlist_rejects_groupadd() -> None:
    real_executor = RealCommandExecutor(enable_real_execution=True)

    with pytest.raises(CommandNotAllowedError, match="groupadd"):
        real_executor.run(["groupadd", "sftp_customer_a_upload"])


def test_real_ensure_group_requires_group_creation_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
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
        if args == ["getent", "group", "sftp_customer_a_upload"]:
            return subprocess.CompletedProcess(args=args, returncode=2, stdout="", stderr="")
        assert args == ["groupadd", "sftp_customer_a_upload"]
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    result = ensure_group(
        "sftp_customer_a_upload",
        executor=RealCommandExecutor(
            enable_real_execution=True,
            allowed_commands=GROUP_CREATION_COMMAND_ALLOWLIST,
        ),
    )

    assert result.created is True
    assert result.already_exists is False
    assert result.command_result.dry_run is False
    assert calls == [
        ["getent", "group", "sftp_customer_a_upload"],
        ["groupadd", "sftp_customer_a_upload"],
    ]


def test_ensure_group_skips_groupadd_when_group_already_exists() -> None:
    executor = ExistingGroupExecutor()
    audit = MemoryAudit()

    result = ensure_group(
        "sftp_customer_a_upload",
        executor=executor,
        actor="worker",
        audit=audit,
    )

    assert result.created is False
    assert result.already_exists is True
    assert result.command == ("getent", "group", "sftp_customer_a_upload")
    assert executor.commands == [("getent", "group", "sftp_customer_a_upload")]
    assert audit.events[-1]["result"] == "already_exists"
    assert audit.events[-1]["command"] == ("getent", "group", "sftp_customer_a_upload")


def test_ensure_group_treats_duplicate_existing_group_as_success() -> None:
    audit = MemoryAudit()

    result = ensure_group(
        "sftp_customer_a_upload",
        executor=DuplicateGroupExecutor(),
        actor="worker",
        audit=audit,
    )

    assert result.created is False
    assert result.already_exists is True
    assert result.command_result.exit_code == 9
    assert audit.events[-1]["result"] == "already_exists"


def test_ensure_group_reports_permission_failure_clearly() -> None:
    with pytest.raises(GroupPermissionError, match="sudo is not supported yet"):
        ensure_group(
            "sftp_customer_a_upload",
            executor=MissingThenPermissionDeniedExecutor(),
        )


def test_ensure_group_membership_dry_run_renders_usermod_without_real_execution() -> None:
    audit = MemoryAudit()

    result = ensure_group_membership(
        "alice",
        "sftp_customer_a_upload",
        executor=DryRunCommandExecutor(),
        actor="admin",
        audit=audit,
    )

    assert result.username == "alice"
    assert result.group_name == "sftp_customer_a_upload"
    assert result.command == ("usermod", "-aG", "sftp_customer_a_upload", "alice")
    assert result.command_result == CommandResult(
        args=("usermod", "-aG", "sftp_customer_a_upload", "alice"),
        returncode=0,
        stdout="DRY RUN: usermod -aG sftp_customer_a_upload alice",
        stderr="",
    )
    assert result.changed is False
    assert result.already_member is False
    assert audit.events[-1]["result"] == "planned"


def test_ensure_group_membership_skips_usermod_when_member_already_exists() -> None:
    executor = ExistingMembershipExecutor()
    audit = MemoryAudit()

    result = ensure_group_membership(
        "alice",
        "sftp_customer_a_upload",
        executor=executor,
        actor="worker",
        audit=audit,
    )

    assert result.changed is False
    assert result.already_member is True
    assert result.command == ("id", "-nG", "alice")
    assert executor.commands == [
        ("getent", "passwd", "alice"),
        ("getent", "group", "sftp_customer_a_upload"),
        ("id", "-nG", "alice"),
    ]
    assert audit.events[-1]["result"] == "already_member"


@pytest.mark.parametrize(
    ("missing_command", "message"),
    [
        (("getent", "passwd", "alice"), "user does not exist"),
        (("getent", "group", "sftp_customer_a_upload"), "group does not exist"),
    ],
)
def test_ensure_group_membership_rejects_missing_user_or_group(
    missing_command: tuple[str, ...],
    message: str,
) -> None:
    with pytest.raises(GroupManagementError, match=message):
        ensure_group_membership(
            "alice",
            "sftp_customer_a_upload",
            executor=MissingPreflightExecutor(missing_command),
        )


@pytest.mark.parametrize(
    ("username", "group_name"),
    [
        ("Alice", "sftp_customer_a_upload"),
        ("alice", "Root"),
        ("bad user", "sftp_customer_a_upload"),
        ("alice", "bad group"),
    ],
)
def test_ensure_group_membership_rejects_invalid_names(username: str, group_name: str) -> None:
    with pytest.raises(GroupManagementError):
        ensure_group_membership(username, group_name, executor=DryRunCommandExecutor())


def test_real_executor_default_allowlist_rejects_usermod() -> None:
    real_executor = RealCommandExecutor(enable_real_execution=True)

    with pytest.raises(CommandNotAllowedError, match="usermod"):
        real_executor.run(["usermod", "-aG", "sftp_customer_a_upload", "alice"])


def test_real_ensure_group_membership_requires_membership_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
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
        outputs = {
            ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("id", "-nG", "alice"): "alice\n",
            ("usermod", "-aG", "sftp_customer_a_upload", "alice"): "",
        }
        command = tuple(args)
        assert command in outputs
        return subprocess.CompletedProcess(args=args, returncode=0, stdout=outputs[command], stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    result = ensure_group_membership(
        "alice",
        "sftp_customer_a_upload",
        executor=RealCommandExecutor(
            enable_real_execution=True,
            allowed_commands=GROUP_MEMBERSHIP_COMMAND_ALLOWLIST,
        ),
    )

    assert result.changed is True
    assert result.already_member is False
    assert calls == [
        ["getent", "passwd", "alice"],
        ["getent", "group", "sftp_customer_a_upload"],
        ["id", "-nG", "alice"],
        ["usermod", "-aG", "sftp_customer_a_upload", "alice"],
    ]


def test_ensure_group_membership_reports_permission_failure_clearly() -> None:
    with pytest.raises(GroupPermissionError, match="sudo is not supported yet"):
        ensure_group_membership(
            "alice",
            "sftp_customer_a_upload",
            executor=MembershipPermissionDeniedExecutor(),
        )


def test_remove_group_membership_dry_run_renders_gpasswd_without_real_execution() -> None:
    audit = MemoryAudit()

    result = remove_group_membership(
        "alice",
        "sftp_customer_a_upload",
        executor=DryRunCommandExecutor(),
        actor="admin",
        audit=audit,
    )

    assert result.username == "alice"
    assert result.group_name == "sftp_customer_a_upload"
    assert result.command == ("gpasswd", "-d", "alice", "sftp_customer_a_upload")
    assert result.command_result == CommandResult(
        args=("gpasswd", "-d", "alice", "sftp_customer_a_upload"),
        returncode=0,
        stdout="DRY RUN: gpasswd -d alice sftp_customer_a_upload",
        stderr="",
    )
    assert result.changed is False
    assert result.already_absent is False
    assert audit.events[-1]["result"] == "planned"


def test_verified_removal_fails_if_linux_still_reports_membership() -> None:
    class UnchangedHost(RemovableMembershipExecutor):
        def run(self, args: Sequence[str]) -> CommandResult:
            if args[0] == "gpasswd":
                return CommandResult(tuple(args), 0, "", "", False)
            return super().run(args)

    with pytest.raises(GroupManagementError, match="Could not verify removal"):
        remove_group_membership(
            "alice", "sftp_customer_a_upload", executor=UnchangedHost(), verify_absence=True
        )


def test_remove_group_membership_uses_gpasswd_and_is_idempotent() -> None:
    executor = RemovableMembershipExecutor()
    audit = MemoryAudit()

    first = remove_group_membership(
        "alice",
        "sftp_customer_a_upload",
        executor=executor,
        actor="worker",
        audit=audit,
    )
    second = remove_group_membership(
        "alice",
        "sftp_customer_a_upload",
        executor=executor,
        actor="worker",
        audit=audit,
    )

    assert first.changed is True
    assert first.already_absent is False
    assert second.changed is False
    assert second.already_absent is True
    assert ("gpasswd", "-d", "alice", "sftp_customer_a_upload") in executor.commands
    assert audit.events[-1]["result"] == "already_absent"


def test_real_remove_group_membership_requires_membership_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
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
        outputs = {
            ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:alice\n",
            ("id", "-nG", "alice"): "alice sftp_customer_a_upload\n",
            ("gpasswd", "-d", "alice", "sftp_customer_a_upload"): "",
        }
        command = tuple(args)
        assert command in outputs
        return subprocess.CompletedProcess(args=args, returncode=0, stdout=outputs[command], stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    result = remove_group_membership(
        "alice",
        "sftp_customer_a_upload",
        executor=RealCommandExecutor(
            enable_real_execution=True,
            allowed_commands=GROUP_MEMBERSHIP_COMMAND_ALLOWLIST,
        ),
    )

    assert result.changed is True
    assert calls == [
        ["getent", "passwd", "alice"],
        ["getent", "group", "sftp_customer_a_upload"],
        ["id", "-nG", "alice"],
        ["gpasswd", "-d", "alice", "sftp_customer_a_upload"],
    ]


def test_remove_group_membership_reports_permission_failure_clearly() -> None:
    with pytest.raises(GroupPermissionError, match="sudo is not supported yet"):
        remove_group_membership(
            "alice",
            "sftp_customer_a_upload",
            executor=RemovalPermissionDeniedExecutor(),
        )
