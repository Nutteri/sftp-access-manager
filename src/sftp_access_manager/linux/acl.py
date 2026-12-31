"""POSIX ACL management."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from sftp_access_manager.core.validators import validate_linux_group_name
from sftp_access_manager.errors.validation import ValidationError
from sftp_access_manager.linux.executor import CommandExecutor, CommandFailedError, CommandResult, acl_removal_command
from sftp_access_manager.linux.inventory import parse_getfacl
from sftp_access_manager.linux.filesystem import FilesystemSafetyError, validate_managed_directory_path


class AclManagementError(Exception):
    """Raised when ACL management cannot safely continue."""


class AclPermissionError(AclManagementError):
    """Raised when the process lacks permission to update ACLs."""


class AclAuditLogger(Protocol):
    """Audit surface used by ACL operations without database imports."""

    def acl_update_planned(
        self,
        *,
        actor: str,
        path: str,
        group_name: str,
        permissions: str,
        dry_run: bool,
    ) -> object:
        """Log that an ACL update was planned."""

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
    ) -> object:
        """Log that an ACL update completed."""


@dataclass(frozen=True, slots=True)
class EnsureGroupAclResult:
    """Result of an ensure-group-acl operation."""

    path: str
    group_name: str
    permissions: str
    command: tuple[str, ...]
    command_result: CommandResult
    changed: bool
    already_matches: bool = False


@dataclass(frozen=True, slots=True)
class AclRemovalResult:
    command: tuple[str, ...]
    changed: bool
    already_absent: bool
    dry_run: bool


def remove_group_acl(
    path: str | Path, group_name: str, *, expected_permissions: str,
    executor: CommandExecutor, managed_roots: Sequence[str], default: bool = False,
) -> AclRemovalResult:
    """Remove only the reviewed named group entry and verify its absence."""
    target = validate_acl_path(path, managed_roots=managed_roots, require_directory=default)
    group = validate_group_name(group_name)
    expected = validate_acl_permissions(expected_permissions)
    command = acl_removal_command(target, group, default=default)
    if not getattr(executor, "enable_real_execution", False):
        return AclRemovalResult(command, False, False, True)

    def read_entry() -> str | None:
        result = current_acl_result(target, executor=executor)
        if result.returncode or result.dry_run:
            raise AclManagementError("ACL inventory unavailable")
        entries = parse_getfacl(result.stdout)
        if (not entries or any(entry.path != target for entry in entries)
                or not any(entry.entry_type == "group" and not entry.qualifier and not entry.default
                           for entry in entries)):
            raise AclManagementError("Incomplete or mismatched ACL inventory")
        matches = [entry.permissions for entry in entries if entry.default == default
                   and entry.entry_type == "group" and entry.qualifier == group]
        if len(matches) > 1:
            raise AclManagementError("Ambiguous ACL inventory")
        return matches[0] if matches else None

    actual = read_entry()
    if actual is None:
        return AclRemovalResult(command, False, True, False)
    if actual != expected:
        raise AclManagementError("ACL changed since review")
    identity = ensure_group_exists(group, executor=executor)
    if identity.returncode or not identity.stdout.startswith(group + ":"):
        raise AclManagementError("Cannot verify group identity")
    result = executor.run(command)
    if result.returncode or result.dry_run or read_entry() is not None:
        raise AclManagementError("ACL removal verification failed")
    return AclRemovalResult(command, True, False, False)


def remove_group_default_acl(
    path: str | Path, group_name: str, *, expected_permissions: str,
    executor: CommandExecutor, managed_roots: Sequence[str],
) -> AclRemovalResult:
    """Remove only the default group entry on this directory."""
    return remove_group_acl(
        path, group_name, expected_permissions=expected_permissions,
        executor=executor, managed_roots=managed_roots, default=True,
    )


def ensure_group_acl(
    path: str | Path,
    group_name: str,
    permissions: str,
    *,
    executor: CommandExecutor,
    managed_roots: Sequence[str],
    actor: str = "system",
    audit: AclAuditLogger | None = None,
) -> EnsureGroupAclResult:
    """Safely ensure a group ACL on a managed path."""
    safe_path = validate_acl_path(path, managed_roots=managed_roots)
    validated_group_name = validate_group_name(group_name)
    validated_permissions = validate_acl_permissions(permissions)
    command = ("setfacl", "-m", f"g:{validated_group_name}:{validated_permissions}", safe_path)
    planned_dry_run = not bool(getattr(executor, "enable_real_execution", False))
    if audit is not None:
        audit.acl_update_planned(
            actor=actor,
            path=safe_path,
            group_name=validated_group_name,
            permissions=validated_permissions,
            dry_run=planned_dry_run,
            acl_kind="access",
        )

    if not planned_dry_run:
        ensure_path_exists(safe_path, executor=executor)
        ensure_group_exists(validated_group_name, executor=executor)
        current_acl = current_acl_result(safe_path, executor=executor)
        if group_acl_matches(current_acl.stdout, group_name=validated_group_name, permissions=validated_permissions):
            if audit is not None:
                audit.acl_update_executed(
                    actor=actor,
                    path=safe_path,
                    group_name=validated_group_name,
                    permissions=validated_permissions,
                    dry_run=False,
                    result="already_matches",
                    command=current_acl.args,
                    acl_kind="access",
                )
            return EnsureGroupAclResult(
                path=safe_path,
                group_name=validated_group_name,
                permissions=validated_permissions,
                command=current_acl.args,
                command_result=current_acl,
                changed=False,
                already_matches=True,
            )

    try:
        result = executor.run(command)
    except CommandFailedError as exc:
        if acl_permission_denied(exc.result):
            raise AclPermissionError(
                f"permission denied setting group ACL for {validated_group_name} on {safe_path}; "
                "run the worker with sufficient privileges. sudo is not supported yet."
            ) from exc
        raise

    if getattr(executor, "_directory", None) is not None:
        observed = current_acl_result(safe_path, executor=executor)
        if observed.dry_run or observed.returncode or not group_acl_matches(
                observed.stdout, group_name=validated_group_name, permissions=validated_permissions):
            raise AclManagementError("ACL write outcome uncertain. Verify before retry")

    if audit is not None:
        audit.acl_update_executed(
            actor=actor,
            path=safe_path,
            group_name=validated_group_name,
            permissions=validated_permissions,
            dry_run=result.dry_run,
            result="planned" if result.dry_run else "succeeded",
            command=command,
            acl_kind="access",
        )
    return EnsureGroupAclResult(
        path=safe_path,
        group_name=validated_group_name,
        permissions=validated_permissions,
        command=command,
        command_result=result,
        changed=not result.dry_run,
    )


def ensure_group_default_acl(
    path: str | Path,
    group_name: str,
    permissions: str,
    *,
    executor: CommandExecutor,
    managed_roots: Sequence[str],
    actor: str = "system",
    audit: AclAuditLogger | None = None,
) -> EnsureGroupAclResult:
    """Safely ensure a default group ACL on a managed directory."""
    safe_path = validate_acl_path(path, managed_roots=managed_roots, require_directory=True)
    validated_group_name = validate_group_name(group_name)
    validated_permissions = validate_acl_permissions(permissions)
    command = ("setfacl", "-d", "-m", f"g:{validated_group_name}:{validated_permissions}", safe_path)
    planned_dry_run = not bool(getattr(executor, "enable_real_execution", False))
    if audit is not None:
        audit.acl_update_planned(
            actor=actor,
            path=safe_path,
            group_name=validated_group_name,
            permissions=validated_permissions,
            dry_run=planned_dry_run,
            acl_kind="default",
        )

    if not planned_dry_run:
        ensure_directory_exists(safe_path, executor=executor)
        ensure_group_exists(validated_group_name, executor=executor)
        current_acl = current_acl_result(safe_path, executor=executor)
        if group_default_acl_matches(
            current_acl.stdout,
            group_name=validated_group_name,
            permissions=validated_permissions,
        ):
            if audit is not None:
                audit.acl_update_executed(
                    actor=actor,
                    path=safe_path,
                    group_name=validated_group_name,
                    permissions=validated_permissions,
                    dry_run=False,
                    result="already_matches",
                    command=current_acl.args,
                    acl_kind="default",
                )
            return EnsureGroupAclResult(
                path=safe_path,
                group_name=validated_group_name,
                permissions=validated_permissions,
                command=current_acl.args,
                command_result=current_acl,
                changed=False,
                already_matches=True,
            )

    try:
        result = executor.run(command)
    except CommandFailedError as exc:
        if acl_permission_denied(exc.result):
            raise AclPermissionError(
                f"permission denied setting default group ACL for {validated_group_name} on {safe_path}; "
                "run the worker with sufficient privileges. sudo is not supported yet."
            ) from exc
        raise

    if getattr(executor, "_directory", None) is not None:
        observed = current_acl_result(safe_path, executor=executor)
        if observed.dry_run or observed.returncode or not group_default_acl_matches(
                observed.stdout, group_name=validated_group_name, permissions=validated_permissions):
            raise AclManagementError("ACL write outcome uncertain. Verify before retry")

    if audit is not None:
        audit.acl_update_executed(
            actor=actor,
            path=safe_path,
            group_name=validated_group_name,
            permissions=validated_permissions,
            dry_run=result.dry_run,
            result="planned" if result.dry_run else "succeeded",
            command=command,
            acl_kind="default",
        )
    return EnsureGroupAclResult(
        path=safe_path,
        group_name=validated_group_name,
        permissions=validated_permissions,
        command=command,
        command_result=result,
        changed=not result.dry_run,
    )


def validate_acl_path(
    path: str | Path,
    *,
    managed_roots: Sequence[str],
    require_directory: bool = False,
) -> str:
    """Validate a managed ACL path."""
    try:
        return validate_managed_directory_path(
            str(path),
            managed_roots=managed_roots,
            require_directory=require_directory,
        )
    except FilesystemSafetyError as exc:
        raise AclManagementError(str(exc)) from exc


def validate_group_name(group_name: str) -> str:
    """Validate a Linux group name for ACL management."""
    try:
        return validate_linux_group_name(group_name)
    except ValidationError as exc:
        raise AclManagementError(str(exc)) from exc


def validate_acl_permissions(permissions: str) -> str:
    """Validate POSIX ACL permissions."""
    if not isinstance(permissions, str) or len(permissions) != 3:
        raise AclManagementError("permissions must be exactly three characters")
    allowed_by_position = ({"r", "-"}, {"w", "-"}, {"x", "-"})
    for character, allowed in zip(permissions, allowed_by_position, strict=True):
        if character not in allowed:
            raise AclManagementError("permissions must use r, w, x, or - in rwx order")
    return permissions


def ensure_path_exists(path: str, *, executor: CommandExecutor) -> CommandResult:
    """Return stat result or raise when the path is missing."""
    command = ("stat", "-c", "%n", path)
    try:
        return executor.run(command)
    except CommandFailedError as exc:
        raise AclManagementError(f"path does not exist: {path}") from exc


def ensure_directory_exists(path: str, *, executor: CommandExecutor) -> CommandResult:
    """Return stat result or raise when the path is missing or not a directory."""
    command = ("stat", "-c", "%F", path)
    try:
        result = executor.run(command)
    except CommandFailedError as exc:
        raise AclManagementError(f"path does not exist: {path}") from exc
    if "directory" not in result.stdout.lower():
        raise AclManagementError(f"path is not a directory: {path}")
    return result


def ensure_group_exists(group_name: str, *, executor: CommandExecutor) -> CommandResult:
    """Return getent group result or raise when the group is missing."""
    command = ("getent", "group", group_name)
    try:
        return executor.run(command)
    except CommandFailedError as exc:
        raise AclManagementError(f"group does not exist: {group_name}") from exc


def current_acl_result(path: str, *, executor: CommandExecutor) -> CommandResult:
    """Return current ACL output for a path."""
    command = ("getfacl", "--absolute-names", path)
    try:
        return executor.run(command)
    except CommandFailedError as exc:
        raise AclManagementError(f"could not read ACL for path: {path}") from exc


def group_acl_matches(output: str, *, group_name: str, permissions: str) -> bool:
    """Return whether getfacl output already contains the desired group ACL."""
    expected = f"group:{group_name}:{permissions}"
    return any(line.strip() == expected for line in output.splitlines())


def group_default_acl_matches(output: str, *, group_name: str, permissions: str) -> bool:
    """Return whether getfacl output already contains the desired default group ACL."""
    expected = f"default:group:{group_name}:{permissions}"
    return any(line.strip() == expected for line in output.splitlines())


def acl_permission_denied(result: CommandResult) -> bool:
    """Return whether setfacl failed because the process lacks privileges."""
    output = f"{result.stdout}\n{result.stderr}".lower()
    permission_markers = (
        "permission denied",
        "operation not permitted",
        "not authorized",
        "permission",
    )
    return result.exit_code != 0 and any(marker in output for marker in permission_markers)
