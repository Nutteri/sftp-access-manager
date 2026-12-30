"""Filesystem structure management."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol

from sftp_access_manager.linux.executor import CommandExecutor, CommandResult


class FilesystemSafetyError(Exception):
    """Raised when a filesystem operation is not inside the approved safety boundary."""


class FilesystemAuditLogger(Protocol):
    """Audit surface used by filesystem operations without importing database-backed audit code."""

    def directory_creation_planned(self, *, actor: str, path: str, dry_run: bool) -> object:
        """Log that directory creation was planned."""

    def directory_creation_executed(
        self,
        *,
        actor: str,
        path: str,
        dry_run: bool,
        result: str,
        command: Sequence[str],
    ) -> object:
        """Log that directory creation completed."""


@dataclass(frozen=True, slots=True)
class EnsureDirectoryResult:
    """Result of an ensure-directory operation."""

    path: str
    command: tuple[str, ...]
    command_result: CommandResult


def ensure_directory(
    path: str,
    *,
    executor: CommandExecutor,
    managed_roots: Sequence[str],
    mode: int | None = None,
    actor: str = "system",
    audit: FilesystemAuditLogger | None = None,
) -> EnsureDirectoryResult:
    """Safely ensure a directory exists below one configured managed root."""
    safe_path = validate_managed_directory_path(path, managed_roots=managed_roots)
    command = mkdir_command(safe_path, mode=mode)
    planned_dry_run = not bool(getattr(executor, "enable_real_execution", False))
    if audit is not None:
        audit.directory_creation_planned(actor=actor, path=safe_path, dry_run=planned_dry_run)
    result = executor.run(command)
    if not result.dry_run:
        validate_managed_directory_path(safe_path, managed_roots=managed_roots, require_directory=True)
    if audit is not None:
        audit.directory_creation_executed(
            actor=actor,
            path=safe_path,
            dry_run=result.dry_run,
            result="planned" if result.dry_run else "succeeded",
            command=command,
        )
    return EnsureDirectoryResult(path=safe_path, command=command, command_result=result)


def mkdir_command(path: str, *, mode: int | None = None) -> tuple[str, ...]:
    """Build the only supported directory creation command."""
    if mode is None:
        return ("mkdir", "-p", path)
    if mode < 0 or mode > 0o777:
        raise FilesystemSafetyError("mode must be between 0000 and 0777")
    return ("mkdir", "-p", "-m", f"{mode:04o}", path)


def validate_managed_directory_path(
    path: str,
    *,
    managed_roots: Sequence[str],
    require_directory: bool = False,
) -> str:
    """Validate that a normalized absolute path stays under configured managed roots."""
    normalized_path = normalize_absolute_path(path)
    normalized_roots = tuple(normalize_absolute_path(root) for root in managed_roots)
    if not normalized_roots:
        raise FilesystemSafetyError("at least one managed root is required")

    target = Path(normalized_path)
    for root in normalized_roots:
        root_path = Path(root)
        if _is_relative_to(target, root_path) and target != root_path:
            ensure_no_symlink_escape(target, root_path, require_directory=require_directory)
            return normalized_path
    raise FilesystemSafetyError("path is outside configured managed roots")


def normalize_absolute_path(path: str) -> str:
    """Return a normalized absolute POSIX path or raise a safety error."""
    if not path:
        raise FilesystemSafetyError("path is required")
    if "\x00" in path or any(ord(character) < 32 for character in path):
        raise FilesystemSafetyError("path contains unsafe control characters")
    parsed = PurePosixPath(path)
    if not parsed.is_absolute():
        raise FilesystemSafetyError("path must be absolute")

    normalized_parts: list[str] = []
    for part in parsed.parts:
        if part in ("", "/", "."):
            continue
        if part == "..":
            raise FilesystemSafetyError("path traversal is not allowed")
        normalized_parts.append(part)
    normalized = PurePosixPath("/", *normalized_parts)
    if normalized != parsed:
        raise FilesystemSafetyError("path must already be normalized")
    if str(normalized) in {"/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var"}:
        raise FilesystemSafetyError("root and system paths are not managed roots")
    return str(normalized)


def ensure_no_symlink_escape(target: Path, root: Path, *, require_directory: bool) -> None:
    """Validate existing path components do not resolve outside the managed root."""
    try:
        resolved_root = root.resolve(strict=True)
    except FileNotFoundError as exc:
        raise FilesystemSafetyError("managed root must exist for real filesystem validation") from exc
    if not resolved_root.is_dir():
        raise FilesystemSafetyError("managed root must be a directory")

    existing = target
    missing_parts = 0
    while not existing.exists():
        if existing == existing.parent:
            raise FilesystemSafetyError("no existing parent directory found")
        existing = existing.parent
        missing_parts += 1

    resolved_existing = existing.resolve(strict=True)
    if not _is_relative_to(resolved_existing, resolved_root):
        raise FilesystemSafetyError("path escapes managed root through a symlink")
    if missing_parts == 0:
        if target.is_symlink():
            raise FilesystemSafetyError("target directory must not be a symlink")
        if require_directory and not target.is_dir():
            raise FilesystemSafetyError("target path exists but is not a directory")


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True
