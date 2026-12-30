"""Centralized validation logic for names, paths, and permissions."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePosixPath

from sftp_access_manager.core.models.permission_grant import Permission
from sftp_access_manager.errors.validation import ValidationError

MAX_LINUX_NAME_LENGTH = 32

_LINUX_NAME_PATTERN = re.compile(r"^[a-z_][a-z0-9_-]*[$]?$")

_RESERVED_SYSTEM_NAMES = frozenset(
    {
        "adm",
        "bin",
        "chrony",
        "daemon",
        "dbus",
        "ftp",
        "games",
        "halt",
        "lp",
        "mail",
        "nobody",
        "operator",
        "polkitd",
        "postfix",
        "root",
        "rpc",
        "rpcuser",
        "shutdown",
        "sshd",
        "sftpm-api",
        "sftpm-worker",
        "sync",
        "systemd-coredump",
        "systemd-network",
        "systemd-resolve",
        "tss",
        "wheel",
    }
)

_FORBIDDEN_SYSTEM_PATHS = tuple(
    PurePosixPath(path)
    for path in (
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",
        "/usr",
        "/var",
    )
)


def validate_linux_username(username: str) -> str:
    """Validate and return a Linux-safe username."""
    return _validate_linux_name(username, field_name="username")


def validate_linux_group_name(group_name: str) -> str:
    """Validate and return a Linux-safe group name."""
    return _validate_linux_name(group_name, field_name="group name")


def validate_role_name(role_name: str) -> str:
    """Validate and return a Linux-safe role name."""
    return _validate_linux_name(role_name, field_name="role name")


def validate_permission(permission: Permission | str) -> Permission:
    """Validate and return an allowed application permission."""
    try:
        return permission if isinstance(permission, Permission) else Permission(permission)
    except (TypeError, ValueError) as exc:
        allowed = ", ".join(item.value for item in Permission)
        raise ValidationError(f"permission must be one of: {allowed}") from exc


def validate_permissions(permissions: Iterable[Permission | str]) -> tuple[Permission, ...]:
    """Validate a collection of permissions and reject duplicates."""
    validated = tuple(validate_permission(permission) for permission in permissions)
    if not validated:
        raise ValidationError("at least one permission is required")
    if len(set(validated)) != len(validated):
        raise ValidationError("permissions must not contain duplicates")
    return validated


def validate_managed_folder_path(
    path: str | PurePosixPath,
    *,
    managed_root: str | PurePosixPath = "/srv/sftp",
) -> PurePosixPath:
    """Validate and return a normalized managed folder path.

    Managed folders must be absolute, normalized, below the managed root, and
    outside common system paths.
    """
    normalized_root = validate_managed_root(managed_root)
    normalized_path = normalize_posix_path(path, field_name="folder path")

    if normalized_path == normalized_root:
        raise ValidationError("folder path must be below the managed root")
    if not is_relative_to(normalized_path, normalized_root):
        raise ValidationError("folder path must be below the managed root")
    validate_not_forbidden_system_path(normalized_path)

    return normalized_path


def validate_managed_root(path: str | PurePosixPath) -> PurePosixPath:
    """Validate and return a normalized SFTP managed root path."""
    normalized_path = normalize_posix_path(path, field_name="managed root")
    if normalized_path == PurePosixPath("/"):
        raise ValidationError("managed root cannot be filesystem root")
    validate_not_forbidden_system_path(normalized_path)
    return normalized_path


def validate_not_forbidden_system_path(path: str | PurePosixPath) -> PurePosixPath:
    """Reject common system paths and descendants."""
    normalized_path = normalize_posix_path(path, field_name="path")
    for forbidden_path in _FORBIDDEN_SYSTEM_PATHS:
        if normalized_path == forbidden_path:
            raise ValidationError(f"path is inside forbidden system path: {forbidden_path}")
        if forbidden_path != PurePosixPath("/") and is_relative_to(normalized_path, forbidden_path):
            raise ValidationError(f"path is inside forbidden system path: {forbidden_path}")
    return normalized_path


def validate_file_mode(mode: int) -> int:
    """Validate a basic POSIX mode value for managed folders."""
    if isinstance(mode, bool) or not isinstance(mode, int):
        raise ValidationError("mode must be an integer")
    if mode < 0 or mode > 0o777:
        raise ValidationError("mode must be between 0o000 and 0o777")
    if mode & 0o002:
        raise ValidationError("managed folders must not be world-writable")
    return mode


def normalize_posix_path(path: str | PurePosixPath, *, field_name: str = "path") -> PurePosixPath:
    """Normalize a POSIX path without touching the host filesystem."""
    raw_path = str(path)
    if not raw_path:
        raise ValidationError(f"{field_name} is required")
    if "\x00" in raw_path:
        raise ValidationError(f"{field_name} must not contain NUL bytes")
    if any(ord(character) < 32 for character in raw_path):
        raise ValidationError(f"{field_name} must not contain control characters")

    parsed_path = PurePosixPath(raw_path)
    if not parsed_path.is_absolute():
        raise ValidationError(f"{field_name} must be absolute")

    normalized_parts: list[str] = []
    for part in parsed_path.parts:
        if part in ("", "/"):
            continue
        if part == ".":
            continue
        if part == "..":
            if not normalized_parts:
                raise ValidationError(f"{field_name} must not escape filesystem root")
            normalized_parts.pop()
            continue
        normalized_parts.append(part)

    normalized = PurePosixPath("/", *normalized_parts)
    if normalized != parsed_path:
        raise ValidationError(f"{field_name} must already be normalized")
    return normalized


def is_relative_to(path: PurePosixPath, parent: PurePosixPath) -> bool:
    """Return whether ``path`` is equal to or below ``parent``."""
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _validate_linux_name(value: str, *, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string")
    if not value:
        raise ValidationError(f"{field_name} is required")
    if value != value.strip():
        raise ValidationError(f"{field_name} must not contain leading or trailing whitespace")
    if len(value) > MAX_LINUX_NAME_LENGTH:
        raise ValidationError(f"{field_name} must be {MAX_LINUX_NAME_LENGTH} characters or fewer")
    if value in _RESERVED_SYSTEM_NAMES or value.startswith("sftpm-"):
        raise ValidationError(f"{field_name} is reserved for the operating system")
    if not _LINUX_NAME_PATTERN.fullmatch(value):
        raise ValidationError(
            f"{field_name} must start with a lowercase letter or underscore and contain only "
            "lowercase letters, digits, underscores, hyphens, and an optional trailing dollar sign"
        )
    if value.startswith("-"):
        raise ValidationError(f"{field_name} must not start with a hyphen")
    return value
