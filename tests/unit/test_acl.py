"""Unit tests for controlled POSIX group ACL management."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
import subprocess

import pytest

from sftp_access_manager.linux import executor
from sftp_access_manager.linux.acl import (
    AclManagementError,
    AclPermissionError,
    ensure_group_acl,
    ensure_group_default_acl,
)
from sftp_access_manager.linux.executor import (
    ACL_COMMAND_ALLOWLIST,
    CommandFailedError,
    CommandNotAllowedError,
    CommandResult,
    DryRunCommandExecutor,
    RealCommandExecutor,
)


@dataclass
class MemoryAudit:
    """ACL audit test double."""

    events: list[dict[str, object]] = field(default_factory=list)

    def acl_update_planned(
        self,
        *,
        actor: str,
        path: str,
        group_name: str,
        permissions: str,
        dry_run: bool,
        acl_kind: str = "access",
    ) -> object:
        self.events.append(
            {
                "action": "acl_update_planned",
                "actor": actor,
                "path": path,
                "group_name": group_name,
                "permissions": permissions,
                "dry_run": dry_run,
                "acl_kind": acl_kind,
            }
        )
        return object()

    def acl_update_executed(
        self,
        *,
        actor: str,
        path: str,
        group_name: str,
        permissions: str,
        dry_run: bool,
        result: str,
        command: Sequence[str],
        acl_kind: str = "access",
    ) -> object:
        self.events.append(
            {
                "action": "acl_update_executed",
                "actor": actor,
                "path": path,
                "group_name": group_name,
                "permissions": permissions,
                "dry_run": dry_run,
                "result": result,
                "command": tuple(command),
                "acl_kind": acl_kind,
            }
        )
        return object()


class ExistingAclExecutor:
    """Executor that reports matching current ACL."""

    enable_real_execution = True

    def __init__(self, path: str) -> None:
        self.path = path
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        outputs = {
            ("stat", "-c", "%n", self.path): f"{self.path}\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("getfacl", "--absolute-names", self.path): (
                f"# file: {self.path}\n"
                "user::rwx\n"
                "group:sftp_customer_a_upload:rwx\n"
                "mask::rwx\n"
                "other::---\n"
            ),
        }
        if command not in outputs:
            raise AssertionError(f"unexpected command: {command}")
        return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)


class ExistingDefaultAclExecutor:
    """Executor that reports matching current default ACL."""

    enable_real_execution = True

    def __init__(self, path: str) -> None:
        self.path = path
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        outputs = {
            ("stat", "-c", "%F", self.path): "directory\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("getfacl", "--absolute-names", self.path): (
                f"# file: {self.path}\n"
                "user::rwx\n"
                "group::r-x\n"
                "other::---\n"
                "default:user::rwx\n"
                "default:group:sftp_customer_a_upload:r-x\n"
                "default:mask::rwx\n"
                "default:other::---\n"
            ),
        }
        if command not in outputs:
            raise AssertionError(f"unexpected command: {command}")
        return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)


class DifferentDefaultAclExecutor:
    """Executor that reports a different default ACL then accepts setfacl."""

    enable_real_execution = True

    def __init__(self, path: str) -> None:
        self.path = path
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        outputs = {
            ("stat", "-c", "%F", self.path): "directory\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("getfacl", "--absolute-names", self.path): (
                f"# file: {self.path}\n"
                "default:group:sftp_customer_a_upload:r--\n"
            ),
            ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", self.path): "",
        }
        if command not in outputs:
            raise AssertionError(f"unexpected command: {command}")
        return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)


class NormalAclOnlyExecutor:
    """Executor that reports a matching normal ACL but no matching default ACL."""

    enable_real_execution = True

    def __init__(self, path: str) -> None:
        self.path = path
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        outputs = {
            ("stat", "-c", "%F", self.path): "directory\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("getfacl", "--absolute-names", self.path): (
                f"# file: {self.path}\n"
                "user::rwx\n"
                "group:sftp_customer_a_upload:r-x\n"
                "mask::rwx\n"
                "other::---\n"
            ),
            ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", self.path): "",
        }
        if command not in outputs:
            raise AssertionError(f"unexpected command: {command}")
        return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)


class MissingPreflightExecutor:
    """Executor that fails one preflight command."""

    enable_real_execution = True

    def __init__(self, path: str, missing_command: tuple[str, ...]) -> None:
        self.path = path
        self.missing_command = missing_command

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        if command == self.missing_command:
            raise CommandFailedError(CommandResult(args=command, returncode=1, stdout="", stderr="", dry_run=False))
        outputs = {
            ("stat", "-c", "%n", self.path): f"{self.path}\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("getfacl", "--absolute-names", self.path): f"# file: {self.path}\nuser::rwx\n",
        }
        return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)


class AclPermissionDeniedExecutor:
    """Executor that reports permission denied on setfacl."""

    enable_real_execution = True

    def __init__(self, path: str) -> None:
        self.path = path

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        outputs = {
            ("stat", "-c", "%n", self.path): f"{self.path}\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("getfacl", "--absolute-names", self.path): f"# file: {self.path}\nuser::rwx\n",
        }
        if command in outputs:
            return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)
        if command == ("setfacl", "-m", "g:sftp_customer_a_upload:rwx", self.path):
            raise CommandFailedError(
                CommandResult(args=command, returncode=1, stdout="", stderr="setfacl: Permission denied\n", dry_run=False)
            )
        raise AssertionError(f"unexpected command: {command}")


class DefaultAclPermissionDeniedExecutor:
    """Executor that reports permission denied on default setfacl."""

    enable_real_execution = True

    def __init__(self, path: str) -> None:
        self.path = path

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        outputs = {
            ("stat", "-c", "%F", self.path): "directory\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("getfacl", "--absolute-names", self.path): f"# file: {self.path}\nuser::rwx\n",
        }
        if command in outputs:
            return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)
        if command == ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", self.path):
            raise CommandFailedError(
                CommandResult(args=command, returncode=1, stdout="", stderr="setfacl: Permission denied\n", dry_run=False)
            )
        raise AssertionError(f"unexpected command: {command}")


def test_ensure_group_acl_dry_run_renders_setfacl_without_real_execution(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()
    audit = MemoryAudit()

    result = ensure_group_acl(
        str(target),
        "sftp_customer_a_upload",
        "rwx",
        executor=DryRunCommandExecutor(),
        managed_roots=[str(managed_root)],
        actor="admin",
        audit=audit,
    )

    assert result.command == ("setfacl", "-m", f"g:sftp_customer_a_upload:rwx", str(target))
    assert result.command_result == CommandResult(
        args=("setfacl", "-m", f"g:sftp_customer_a_upload:rwx", str(target)),
        returncode=0,
        stdout=f"DRY RUN: setfacl -m g:sftp_customer_a_upload:rwx {target}",
        stderr="",
    )
    assert result.changed is False
    assert result.already_matches is False
    assert audit.events[-1]["result"] == "planned"


def test_ensure_group_acl_skips_setfacl_when_acl_already_matches(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()
    target.mkdir()
    audit = MemoryAudit()
    acl_executor = ExistingAclExecutor(str(target))

    result = ensure_group_acl(
        str(target),
        "sftp_customer_a_upload",
        "rwx",
        executor=acl_executor,
        managed_roots=[str(managed_root)],
        actor="worker",
        audit=audit,
    )

    assert result.changed is False
    assert result.already_matches is True
    assert result.command == ("getfacl", "--absolute-names", str(target))
    assert acl_executor.commands == [
        ("stat", "-c", "%n", str(target)),
        ("getent", "group", "sftp_customer_a_upload"),
        ("getfacl", "--absolute-names", str(target)),
    ]
    assert audit.events[-1]["result"] == "already_matches"


def test_ensure_group_acl_rejects_invalid_group(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    with pytest.raises(AclManagementError):
        ensure_group_acl(
            str(managed_root / "inbound"),
            "Root",
            "rwx",
            executor=DryRunCommandExecutor(),
            managed_roots=[str(managed_root)],
        )


def test_ensure_group_default_acl_rejects_invalid_group_before_rendering_command(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    with pytest.raises(AclManagementError):
        ensure_group_default_acl(
            str(managed_root / "inbound"),
            "bad:group",
            "rwx",
            executor=DryRunCommandExecutor(),
            managed_roots=[str(managed_root)],
        )


@pytest.mark.parametrize("permissions", ["rw", "rwxr", "wxr", "rwz", "read", "abc"])
def test_ensure_group_acl_rejects_invalid_permissions(tmp_path: Path, permissions: str) -> None:
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    with pytest.raises(AclManagementError):
        ensure_group_acl(
            str(managed_root / "inbound"),
            "sftp_customer_a_upload",
            permissions,
            executor=DryRunCommandExecutor(),
            managed_roots=[str(managed_root)],
        )


@pytest.mark.parametrize("permissions", ["r--", "rw-", "r-x", "rwx", "---"])
def test_ensure_group_acl_accepts_strict_rwx_order_permissions(tmp_path: Path, permissions: str) -> None:
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    result = ensure_group_acl(
        str(managed_root / "inbound"),
        "sftp_customer_a_upload",
        permissions,
        executor=DryRunCommandExecutor(),
        managed_roots=[str(managed_root)],
    )

    assert result.permissions == permissions


def test_ensure_group_acl_rejects_outside_root_path(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    with pytest.raises(AclManagementError, match="outside"):
        ensure_group_acl(
            str(tmp_path / "outside"),
            "sftp_customer_a_upload",
            "rwx",
            executor=DryRunCommandExecutor(),
            managed_roots=[str(managed_root)],
        )


def test_ensure_group_default_acl_dry_run_renders_setfacl_default_without_real_execution(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()
    audit = MemoryAudit()

    result = ensure_group_default_acl(
        target,
        "sftp_customer_a_upload",
        "r-x",
        executor=DryRunCommandExecutor(),
        managed_roots=[str(managed_root)],
        actor="admin",
        audit=audit,
    )

    assert result.command == ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", str(target))
    assert result.command_result == CommandResult(
        args=("setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", str(target)),
        returncode=0,
        stdout=f"DRY RUN: setfacl -d -m g:sftp_customer_a_upload:r-x {target}",
        stderr="",
    )
    assert result.changed is False
    assert result.already_matches is False
    assert audit.events[-1]["result"] == "planned"


def test_ensure_group_default_acl_skips_setfacl_when_default_acl_already_matches(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()
    target.mkdir()
    audit = MemoryAudit()
    acl_executor = ExistingDefaultAclExecutor(str(target))

    result = ensure_group_default_acl(
        str(target),
        "sftp_customer_a_upload",
        "r-x",
        executor=acl_executor,
        managed_roots=[str(managed_root)],
        actor="worker",
        audit=audit,
    )

    assert result.changed is False
    assert result.already_matches is True
    assert result.command == ("getfacl", "--absolute-names", str(target))
    assert acl_executor.commands == [
        ("stat", "-c", "%F", str(target)),
        ("getent", "group", "sftp_customer_a_upload"),
        ("getfacl", "--absolute-names", str(target)),
    ]
    assert audit.events[-1]["result"] == "already_matches"


def test_ensure_group_default_acl_updates_when_default_acl_differs(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()
    target.mkdir()
    acl_executor = DifferentDefaultAclExecutor(str(target))

    result = ensure_group_default_acl(
        str(target),
        "sftp_customer_a_upload",
        "r-x",
        executor=acl_executor,
        managed_roots=[str(managed_root)],
    )

    assert result.changed is True
    assert result.already_matches is False
    assert result.command == ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", str(target))
    assert acl_executor.commands == [
        ("stat", "-c", "%F", str(target)),
        ("getent", "group", "sftp_customer_a_upload"),
        ("getfacl", "--absolute-names", str(target)),
        ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", str(target)),
    ]


@pytest.mark.parametrize("permissions", ["wrx", "rx", "read", "abc"])
def test_ensure_group_default_acl_rejects_invalid_permissions(tmp_path: Path, permissions: str) -> None:
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    with pytest.raises(AclManagementError):
        ensure_group_default_acl(
            str(managed_root / "inbound"),
            "sftp_customer_a_upload",
            permissions,
            executor=DryRunCommandExecutor(),
            managed_roots=[str(managed_root)],
        )


@pytest.mark.parametrize("permissions", ["r--", "rw-", "r-x", "rwx", "---"])
def test_ensure_group_default_acl_accepts_strict_rwx_order_permissions(
    tmp_path: Path,
    permissions: str,
) -> None:
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    result = ensure_group_default_acl(
        str(managed_root / "inbound"),
        "sftp_customer_a_upload",
        permissions,
        executor=DryRunCommandExecutor(),
        managed_roots=[str(managed_root)],
    )

    assert result.permissions == permissions


def test_ensure_group_default_acl_rejects_outside_root_path(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    with pytest.raises(AclManagementError, match="outside"):
        ensure_group_default_acl(
            str(tmp_path / "outside"),
            "sftp_customer_a_upload",
            "r-x",
            executor=DryRunCommandExecutor(),
            managed_roots=[str(managed_root)],
        )


def test_ensure_group_default_acl_rejects_non_directory_target(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "file.txt"
    managed_root.mkdir()
    target.write_text("not a directory", encoding="utf-8")

    with pytest.raises(AclManagementError, match="not a directory"):
        ensure_group_default_acl(
            str(target),
            "sftp_customer_a_upload",
            "r-x",
            executor=DryRunCommandExecutor(),
            managed_roots=[str(managed_root)],
        )


def test_ensure_group_default_acl_dry_run_renders_missing_intended_path_without_claiming_existence(
    tmp_path: Path,
) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "missing"
    managed_root.mkdir()

    result = ensure_group_default_acl(
        str(target),
        "sftp_customer_a_upload",
        "r-x",
        executor=DryRunCommandExecutor(),
        managed_roots=[str(managed_root)],
    )

    assert not target.exists()
    assert result.command == ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", str(target))
    assert result.command_result.dry_run is True
    assert result.changed is False
    assert result.already_matches is False


def test_ensure_group_default_acl_does_not_use_recursive_setfacl_flags(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()

    result = ensure_group_default_acl(
        str(target),
        "sftp_customer_a_upload",
        "r-x",
        executor=DryRunCommandExecutor(),
        managed_roots=[str(managed_root)],
    )

    assert "-R" not in result.command
    assert "--recursive" not in result.command


def test_ensure_group_default_acl_uses_argv_tuple(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()

    result = ensure_group_default_acl(
        str(target),
        "sftp_customer_a_upload",
        "r-x",
        executor=DryRunCommandExecutor(),
        managed_roots=[str(managed_root)],
    )

    assert isinstance(result.command, tuple)
    assert result.command == ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", str(target))


def test_real_executor_default_allowlist_rejects_setfacl() -> None:
    real_executor = RealCommandExecutor(enable_real_execution=True)

    with pytest.raises(CommandNotAllowedError, match="setfacl"):
        real_executor.run(["setfacl", "-m", "g:sftp_customer_a_upload:rwx", "/tmp/sftp-manager-test"])


def test_real_ensure_group_acl_requires_acl_allowlist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()
    target.mkdir()
    calls: list[list[str]] = []

    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
        pass_fds: tuple[int, ...] = (),
    ) -> subprocess.CompletedProcess[str]:
        if args[0] in ("setfacl", "getfacl"):
            assert pass_fds == (13,) and args[-1] == "/proc/self/fd/13"
        calls.append(args)
        if args[0] == "getfacl" and len(calls) == 5:
            entry = ("default:group:sftp_customer_a_upload:r-x" if "-d" in calls[3]
                     else "group:sftp_customer_a_upload:rwx")
            return subprocess.CompletedProcess(args, 0, f"# file: /proc/self/fd/13\nuser::rwx\n{entry}\n", "")
        assert shell is False
        outputs = {
            ("stat", "-c", "%n", str(target)): f"{target}\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("getfacl", "--absolute-names", "/proc/self/fd/13"): f"# file: {target}\nuser::rwx\n",
            ("setfacl", "-m", "g:sftp_customer_a_upload:rwx", "/proc/self/fd/13"): "",
        }
        command = tuple(args)
        assert command in outputs
        return subprocess.CompletedProcess(args=args, returncode=0, stdout=outputs[command], stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    from unittest.mock import Mock
    real = RealCommandExecutor(enable_real_execution=True, allowed_commands=ACL_COMMAND_ALLOWLIST)
    real._directory = Mock(fd=13, path=str(target))
    result = ensure_group_acl(
        str(target),
        "sftp_customer_a_upload",
        "rwx",
        executor=real,
        managed_roots=[str(managed_root)],
    )

    assert result.changed is True
    assert result.already_matches is False
    assert calls[-1] == calls[2] and len(calls) == 5
    assert calls[:4] == [
        ["stat", "-c", "%n", str(target)],
        ["getent", "group", "sftp_customer_a_upload"],
        ["getfacl", "--absolute-names", "/proc/self/fd/13"],
        ["setfacl", "-m", "g:sftp_customer_a_upload:rwx", "/proc/self/fd/13"],
    ]


def test_real_ensure_group_default_acl_requires_acl_allowlist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()
    target.mkdir()
    calls: list[list[str]] = []

    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
        pass_fds: tuple[int, ...] = (),
    ) -> subprocess.CompletedProcess[str]:
        if args[0] in ("setfacl", "getfacl"):
            assert pass_fds == (13,) and args[-1] == "/proc/self/fd/13"
        calls.append(args)
        if args[0] == "getfacl" and len(calls) == 5:
            entry = ("default:group:sftp_customer_a_upload:r-x" if "-d" in calls[3]
                     else "group:sftp_customer_a_upload:rwx")
            return subprocess.CompletedProcess(args, 0, f"# file: /proc/self/fd/13\nuser::rwx\n{entry}\n", "")
        assert shell is False
        outputs = {
            ("stat", "-c", "%F", str(target)): "directory\n",
            ("getent", "group", "sftp_customer_a_upload"): "sftp_customer_a_upload:x:2000:\n",
            ("getfacl", "--absolute-names", "/proc/self/fd/13"): f"# file: {target}\ndefault:group:sftp_customer_a_upload:r--\n",
            ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", "/proc/self/fd/13"): "",
        }
        command = tuple(args)
        assert command in outputs
        return subprocess.CompletedProcess(args=args, returncode=0, stdout=outputs[command], stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    audit = MemoryAudit()
    from unittest.mock import Mock
    real = RealCommandExecutor(enable_real_execution=True, allowed_commands=ACL_COMMAND_ALLOWLIST)
    real._directory = Mock(fd=13, path=str(target))
    result = ensure_group_default_acl(
        str(target),
        "sftp_customer_a_upload",
        "r-x",
        executor=real,
        managed_roots=[str(managed_root)],
        actor="worker",
        audit=audit,
    )

    assert result.changed is True
    assert calls[-1] == calls[2] and len(calls) == 5
    assert calls[:4] == [
        ["stat", "-c", "%F", str(target)],
        ["getent", "group", "sftp_customer_a_upload"],
        ["getfacl", "--absolute-names", "/proc/self/fd/13"],
        ["setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", "/proc/self/fd/13"],
    ]
    assert audit.events[-1]["result"] == "succeeded"
    assert audit.events[-1]["acl_kind"] == "default"


def test_ensure_group_default_acl_does_not_treat_normal_acl_as_matching_default_acl(
    tmp_path: Path,
) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()
    target.mkdir()
    acl_executor = NormalAclOnlyExecutor(str(target))

    result = ensure_group_default_acl(
        str(target),
        "sftp_customer_a_upload",
        "r-x",
        executor=acl_executor,
        managed_roots=[str(managed_root)],
    )

    assert result.changed is True
    assert result.already_matches is False
    assert acl_executor.commands == [
        ("stat", "-c", "%F", str(target)),
        ("getent", "group", "sftp_customer_a_upload"),
        ("getfacl", "--absolute-names", str(target)),
        ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:r-x", str(target)),
    ]


@pytest.mark.parametrize(
    ("missing_command", "message"),
    [
        (("stat", "-c", "%n", "PATH"), "path does not exist"),
        (("getent", "group", "sftp_customer_a_upload"), "group does not exist"),
    ],
)
def test_ensure_group_acl_rejects_missing_preflight(
    tmp_path: Path,
    missing_command: tuple[str, ...],
    message: str,
) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()
    target.mkdir()
    command = ("stat", "-c", "%n", str(target)) if missing_command[-1] == "PATH" else missing_command

    with pytest.raises(AclManagementError, match=message):
        ensure_group_acl(
            str(target),
            "sftp_customer_a_upload",
            "rwx",
            executor=MissingPreflightExecutor(str(target), command),
            managed_roots=[str(managed_root)],
        )


def test_ensure_group_acl_reports_permission_failure_clearly(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()
    target.mkdir()

    with pytest.raises(AclPermissionError, match="sudo is not supported yet"):
        ensure_group_acl(
            str(target),
            "sftp_customer_a_upload",
            "rwx",
            executor=AclPermissionDeniedExecutor(str(target)),
            managed_roots=[str(managed_root)],
        )


def test_ensure_group_default_acl_reports_permission_failure_clearly(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()
    target.mkdir()

    with pytest.raises(AclPermissionError, match="sudo is not supported yet"):
        ensure_group_default_acl(
            str(target),
            "sftp_customer_a_upload",
            "r-x",
            executor=DefaultAclPermissionDeniedExecutor(str(target)),
            managed_roots=[str(managed_root)],
        )


def test_existing_ensure_group_acl_behavior_remains_unchanged(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "inbound"
    managed_root.mkdir()

    result = ensure_group_acl(
        str(target),
        "sftp_customer_a_upload",
        "rwx",
        executor=DryRunCommandExecutor(),
        managed_roots=[str(managed_root)],
    )

    assert result.command == ("setfacl", "-m", "g:sftp_customer_a_upload:rwx", str(target))
