"""Unit tests for controlled filesystem mutations."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from sftp_access_manager.linux.executor import (
    CommandResult,
    DIRECTORY_CREATION_COMMAND_ALLOWLIST,
    DryRunCommandExecutor,
    RealCommandExecutor,
    RealExecutionDisabledError,
)
from sftp_access_manager.linux.filesystem import FilesystemSafetyError, ensure_directory


@dataclass
class MemoryAudit:
    """Filesystem audit test double."""

    events: list[dict[str, object]] = field(default_factory=list)

    def directory_creation_planned(self, *, actor: str, path: str, dry_run: bool) -> object:
        self.events.append(
            {
                "action": "directory_creation_planned",
                "actor": actor,
                "path": path,
                "dry_run": dry_run,
            }
        )
        return object()

    def directory_creation_executed(
        self,
        *,
        actor: str,
        path: str,
        dry_run: bool,
        result: str,
        command: Sequence[str],
    ) -> object:
        self.events.append(
            {
                "action": "directory_creation_executed",
                "actor": actor,
                "path": path,
                "dry_run": dry_run,
                "result": result,
                "command": tuple(command),
            }
        )
        return object()


def test_ensure_directory_dry_run_renders_mkdir_without_creating_directory(tmp_path: Path) -> None:
    target = tmp_path / "managed" / "customer-a" / "inbound"
    managed_root = tmp_path / "managed"
    managed_root.mkdir()
    audit = MemoryAudit()

    result = ensure_directory(
        str(target),
        executor=DryRunCommandExecutor(),
        managed_roots=[str(managed_root)],
        actor="admin",
        audit=audit,
    )

    assert result.command == ("mkdir", "-p", str(target))
    assert result.command_result == CommandResult(
        args=("mkdir", "-p", str(target)),
        returncode=0,
        stdout=f"DRY RUN: mkdir -p {target}",
        stderr="",
    )
    assert not target.exists()
    assert [event["action"] for event in audit.events] == [
        "directory_creation_planned",
        "directory_creation_executed",
    ]
    assert audit.events[-1]["result"] == "planned"


def test_ensure_directory_supports_mkdir_mode_without_chmod(tmp_path: Path) -> None:
    target = tmp_path / "managed" / "customer-a" / "inbound"
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    result = ensure_directory(
        str(target),
        executor=DryRunCommandExecutor(),
        managed_roots=[str(managed_root)],
        mode=0o750,
    )

    assert result.command == ("mkdir", "-p", "-m", "0750", str(target))


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "relative/path",
        "/tmp/../etc",
        "/etc/passwd",
        "/",
    ],
)
def test_ensure_directory_rejects_unsafe_paths(tmp_path: Path, unsafe_path: str) -> None:
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    with pytest.raises(FilesystemSafetyError):
        ensure_directory(
            unsafe_path,
            executor=DryRunCommandExecutor(),
            managed_roots=[str(managed_root)],
        )


def test_ensure_directory_rejects_paths_outside_managed_roots(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    with pytest.raises(FilesystemSafetyError, match="outside"):
        ensure_directory(
            str(tmp_path / "outside" / "inbound"),
            executor=DryRunCommandExecutor(),
            managed_roots=[str(managed_root)],
        )


def test_ensure_directory_rejects_symlink_escape(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    outside = tmp_path / "outside"
    managed_root.mkdir()
    outside.mkdir()
    (managed_root / "link").symlink_to(outside)

    with pytest.raises(FilesystemSafetyError, match="symlink"):
        ensure_directory(
            str(managed_root / "link" / "escaped"),
            executor=DryRunCommandExecutor(),
            managed_roots=[str(managed_root)],
        )


def test_real_ensure_directory_requires_executor_enablement(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    managed_root.mkdir()

    with pytest.raises(RealExecutionDisabledError, match="disabled"):
        ensure_directory(
            str(managed_root / "customer-a" / "inbound"),
            executor=RealCommandExecutor(allowed_commands=DIRECTORY_CREATION_COMMAND_ALLOWLIST),
            managed_roots=[str(managed_root)],
        )


def test_real_ensure_directory_creates_only_inside_sandboxed_temp_root(tmp_path: Path) -> None:
    managed_root = tmp_path / "managed"
    target = managed_root / "customer-a" / "inbound"
    managed_root.mkdir()
    audit = MemoryAudit()

    result = ensure_directory(
        str(target),
        executor=RealCommandExecutor(
            enable_real_execution=True,
            allowed_commands=DIRECTORY_CREATION_COMMAND_ALLOWLIST,
        ),
        managed_roots=[str(managed_root)],
        actor="worker",
        audit=audit,
    )

    assert target.is_dir()
    assert result.command == ("mkdir", "-p", str(target))
    assert result.command_result.dry_run is False
    assert result.command_result.exit_code == 0
    assert audit.events[0]["dry_run"] is False
    assert audit.events[-1]["result"] == "succeeded"
