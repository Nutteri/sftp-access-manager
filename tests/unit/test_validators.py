"""Unit tests for core validators."""

from pathlib import PurePosixPath

import pytest

from sftp_access_manager.core.models.permission_grant import Permission
from sftp_access_manager.core.validators import (
    normalize_posix_path,
    validate_file_mode,
    validate_linux_group_name,
    validate_linux_username,
    validate_managed_folder_path,
    validate_managed_root,
    validate_not_forbidden_system_path,
    validate_permission,
    validate_permissions,
    validate_role_name,
)
from sftp_access_manager.errors.validation import ValidationError


@pytest.mark.parametrize(
    "username",
    [
        "alice",
        "sftp_user",
        "svc-sftp01",
        "_service",
        "machine$",
        "a" * 32,
    ],
)
def test_validate_linux_username_accepts_linux_safe_names(username: str) -> None:
    assert validate_linux_username(username) == username


@pytest.mark.parametrize(
    "username",
    [
        "",
        "Alice",
        "1alice",
        "-alice",
        "alice.",
        "alice@example",
        "alice/sftp",
        "alice sftp",
        "alice\n",
        " alice",
        "alice ",
        "a" * 33,
        "root",
        "daemon",
        "sshd",
        "wheel",
    ],
)
def test_validate_linux_username_rejects_unsafe_or_reserved_names(username: str) -> None:
    with pytest.raises(ValidationError):
        validate_linux_username(username)


@pytest.mark.parametrize("name", ["sftp_readers", "role-admin", "_ops", "team42"])
def test_validate_linux_group_and_role_names_accept_safe_names(name: str) -> None:
    assert validate_linux_group_name(name) == name
    assert validate_role_name(name) == name


@pytest.mark.parametrize("name", ["", "RoleAdmin", "role.admin", "role/admin", "root", "wheel"])
def test_validate_linux_group_and_role_names_reject_invalid_names(name: str) -> None:
    with pytest.raises(ValidationError):
        validate_linux_group_name(name)
    with pytest.raises(ValidationError):
        validate_role_name(name)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("read", Permission.READ),
        ("write", Permission.WRITE),
        ("manage", Permission.MANAGE),
        (Permission.READ, Permission.READ),
    ],
)
def test_validate_permission_accepts_allowed_permissions(
    value: Permission | str,
    expected: Permission,
) -> None:
    assert validate_permission(value) == expected


@pytest.mark.parametrize("permission", ["", "delete", "admin", "READ"])
def test_validate_permission_rejects_unknown_permissions(permission: str) -> None:
    with pytest.raises(ValidationError):
        validate_permission(permission)


def test_validate_permissions_accepts_unique_permissions() -> None:
    assert validate_permissions(["read", Permission.WRITE]) == (Permission.READ, Permission.WRITE)


@pytest.mark.parametrize("permissions", [[], ["read", Permission.READ]])
def test_validate_permissions_rejects_empty_or_duplicate_permissions(
    permissions: list[Permission | str],
) -> None:
    with pytest.raises(ValidationError):
        validate_permissions(permissions)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/srv/sftp/customer-a", PurePosixPath("/srv/sftp/customer-a")),
        (PurePosixPath("/srv/sftp/customer-a/inbox"), PurePosixPath("/srv/sftp/customer-a/inbox")),
    ],
)
def test_validate_managed_folder_path_accepts_paths_below_managed_root(
    path: str | PurePosixPath,
    expected: PurePosixPath,
) -> None:
    assert validate_managed_folder_path(path) == expected


@pytest.mark.parametrize(
    "path",
    [
        "",
        "relative/path",
        "/srv/sftp",
        "/srv/sftp/../etc",
        "/srv/sftp/customer/../../etc",
        "/etc/passwd",
        "/var/lib/app",
        "/home/alice",
        "/tmp/upload",
        "/srv/sftp/customer\x00a",
        "/srv/sftp/customer\n",
    ],
)
def test_validate_managed_folder_path_rejects_unsafe_paths(path: str) -> None:
    with pytest.raises(ValidationError):
        validate_managed_folder_path(path)


def test_validate_managed_folder_path_honors_custom_managed_root() -> None:
    assert validate_managed_folder_path(
        "/data/sftp/customer-a",
        managed_root="/data/sftp",
    ) == PurePosixPath("/data/sftp/customer-a")


def test_validate_managed_folder_path_rejects_paths_outside_custom_managed_root() -> None:
    with pytest.raises(ValidationError):
        validate_managed_folder_path("/srv/sftp/customer-a", managed_root="/data/sftp")


@pytest.mark.parametrize("path", ["/srv/sftp", "/data/sftp"])
def test_validate_managed_root_accepts_non_system_absolute_paths(path: str) -> None:
    assert validate_managed_root(path) == PurePosixPath(path)


@pytest.mark.parametrize("path", ["/", "/etc", "/etc/sftp", "/var", "/var/sftp", "srv/sftp"])
def test_validate_managed_root_rejects_system_or_relative_paths(path: str) -> None:
    with pytest.raises(ValidationError):
        validate_managed_root(path)


@pytest.mark.parametrize("path", ["/etc", "/etc/ssh", "/usr/local/bin", "/root/.ssh", "/"])
def test_validate_not_forbidden_system_path_rejects_system_paths(path: str) -> None:
    with pytest.raises(ValidationError):
        validate_not_forbidden_system_path(path)


@pytest.mark.parametrize("path", ["/srv/sftp/customer-a", "/data/sftp/customer-a"])
def test_validate_not_forbidden_system_path_accepts_non_system_paths(path: str) -> None:
    assert validate_not_forbidden_system_path(path) == PurePosixPath(path)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/srv/sftp/customer-a", PurePosixPath("/srv/sftp/customer-a")),
        (PurePosixPath("/srv/sftp/customer-a"), PurePosixPath("/srv/sftp/customer-a")),
    ],
)
def test_normalize_posix_path_accepts_absolute_normalized_paths(
    path: str | PurePosixPath,
    expected: PurePosixPath,
) -> None:
    assert normalize_posix_path(path) == expected


@pytest.mark.parametrize(
    "path",
    [
        "",
        "srv/sftp",
        "../srv/sftp",
        "/srv/../etc",
        "/srv/sftp\x00/customer",
        "/srv/sftp/customer\tname",
    ],
)
def test_normalize_posix_path_rejects_invalid_paths(path: str) -> None:
    with pytest.raises(ValidationError):
        normalize_posix_path(path)


@pytest.mark.parametrize("mode", [0o700, 0o750, 0o755, 0o770])
def test_validate_file_mode_accepts_safe_modes(mode: int) -> None:
    assert validate_file_mode(mode) == mode


@pytest.mark.parametrize("mode", [-1, 0o1000, 0o777, 0o666, 0o002])
def test_validate_file_mode_rejects_invalid_or_world_writable_modes(mode: int) -> None:
    with pytest.raises(ValidationError):
        validate_file_mode(mode)


def test_validate_file_mode_rejects_non_integer() -> None:
    with pytest.raises(ValidationError):
        validate_file_mode("755")  # type: ignore[arg-type]

