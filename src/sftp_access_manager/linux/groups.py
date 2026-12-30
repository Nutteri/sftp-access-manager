"""Linux group management."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from sftp_access_manager.core.validators import validate_linux_group_name, validate_linux_username
from sftp_access_manager.errors.validation import ValidationError
from sftp_access_manager.linux.executor import CommandExecutor, CommandFailedError, CommandResult


class GroupManagementError(Exception):
    """Raised when group management cannot safely continue."""


class GroupPermissionError(GroupManagementError):
    """Raised when the process lacks permission to create Linux groups."""


class GroupAuditLogger(Protocol):
    """Audit surface used by group operations without database imports."""

    def group_creation_planned(self, *, actor: str, group_name: str, dry_run: bool) -> object:
        """Log that group creation was planned."""

    def group_creation_executed(
        self,
        *,
        actor: str,
        group_name: str,
        dry_run: bool,
        result: str,
        command: Sequence[str],
    ) -> object:
        """Log that group creation completed."""

    def group_membership_planned(
        self,
        *,
        actor: str,
        username: str,
        group_name: str,
        dry_run: bool,
    ) -> object:
        """Log that group membership was planned."""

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
        """Log that group membership completed."""

    def group_membership_removal_planned(
        self,
        *,
        actor: str,
        username: str,
        group_name: str,
        dry_run: bool,
    ) -> object:
        """Log that group membership removal was planned."""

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
        """Log that group membership removal completed."""


@dataclass(frozen=True, slots=True)
class EnsureGroupResult:
    """Result of an ensure-group operation."""

    group_name: str
    command: tuple[str, ...]
    command_result: CommandResult
    created: bool
    already_exists: bool = False


@dataclass(frozen=True, slots=True)
class EnsureGroupMembershipResult:
    """Result of an ensure-group-membership operation."""

    username: str
    group_name: str
    command: tuple[str, ...]
    command_result: CommandResult
    changed: bool
    already_member: bool = False


@dataclass(frozen=True, slots=True)
class RemoveGroupMembershipResult:
    """Result of a remove-group-membership operation."""

    username: str
    group_name: str
    command: tuple[str, ...]
    command_result: CommandResult
    changed: bool
    already_absent: bool = False


def ensure_group(
    group_name: str,
    *,
    executor: CommandExecutor,
    actor: str = "system",
    audit: GroupAuditLogger | None = None,
    gid: int | None = None,
) -> EnsureGroupResult:
    """Safely ensure a Linux group exists."""
    validated_group_name = validate_group_name(group_name)
    if gid is not None and (type(gid) is not int or not 1000 <= gid < 65534):
        raise ValueError("Unsafe group ID")
    command = (("groupadd", "--gid", str(gid), "--", validated_group_name)
               if gid is not None else ("groupadd", validated_group_name))
    planned_dry_run = not bool(getattr(executor, "enable_real_execution", False))
    if audit is not None:
        audit.group_creation_planned(
            actor=actor,
            group_name=validated_group_name,
            dry_run=planned_dry_run,
        )

    if not planned_dry_run:
        existing_group = existing_group_result(validated_group_name, executor=executor)
        if existing_group is not None:
            if audit is not None:
                audit.group_creation_executed(
                    actor=actor,
                    group_name=validated_group_name,
                    dry_run=False,
                    result="already_exists",
                    command=existing_group.args,
                )
            return EnsureGroupResult(
                group_name=validated_group_name,
                command=existing_group.args,
                command_result=existing_group,
                created=False,
                already_exists=True,
            )

    try:
        result = executor.run(command)
    except CommandFailedError as exc:
        if group_permission_denied(exc.result):
            raise GroupPermissionError(
                f"permission denied creating group {validated_group_name}; "
                "run the worker with sufficient privileges. sudo is not supported yet."
            ) from exc
        if not group_already_exists(exc.result):
            raise
        if audit is not None:
            audit.group_creation_executed(
                actor=actor,
                group_name=validated_group_name,
                dry_run=False,
                result="already_exists",
                command=command,
            )
        return EnsureGroupResult(
            group_name=validated_group_name,
            command=command,
            command_result=exc.result,
            created=False,
            already_exists=True,
        )

    if audit is not None:
        audit.group_creation_executed(
            actor=actor,
            group_name=validated_group_name,
            dry_run=result.dry_run,
            result="planned" if result.dry_run else "succeeded",
            command=command,
        )
    return EnsureGroupResult(
        group_name=validated_group_name,
        command=command,
        command_result=result,
        created=not result.dry_run,
    )


def ensure_group_membership(
    username: str,
    group_name: str,
    *,
    executor: CommandExecutor,
    actor: str = "system",
    audit: GroupAuditLogger | None = None,
) -> EnsureGroupMembershipResult:
    """Safely ensure a Linux user is a member of a Linux group."""
    validated_username = validate_username(username)
    validated_group_name = validate_group_name(group_name)
    command = ("usermod", "-aG", validated_group_name, validated_username)
    planned_dry_run = not bool(getattr(executor, "enable_real_execution", False))
    if audit is not None:
        audit.group_membership_planned(
            actor=actor,
            username=validated_username,
            group_name=validated_group_name,
            dry_run=planned_dry_run,
        )

    if not planned_dry_run:
        ensure_user_exists(validated_username, executor=executor)
        ensure_group_exists(validated_group_name, executor=executor)
        memberships = membership_result(validated_username, executor=executor)
        if validated_group_name in memberships.stdout.split():
            if audit is not None:
                audit.group_membership_executed(
                    actor=actor,
                    username=validated_username,
                    group_name=validated_group_name,
                    dry_run=False,
                    result="already_member",
                    command=memberships.args,
                )
            return EnsureGroupMembershipResult(
                username=validated_username,
                group_name=validated_group_name,
                command=memberships.args,
                command_result=memberships,
                changed=False,
                already_member=True,
            )

    try:
        result = executor.run(command)
    except CommandFailedError as exc:
        if group_permission_denied(exc.result):
            raise GroupPermissionError(
                f"permission denied adding user {validated_username} to group {validated_group_name}; "
                "run the worker with sufficient privileges. sudo is not supported yet."
            ) from exc
        raise

    if audit is not None:
        audit.group_membership_executed(
            actor=actor,
            username=validated_username,
            group_name=validated_group_name,
            dry_run=result.dry_run,
            result="planned" if result.dry_run else "succeeded",
            command=command,
        )
    return EnsureGroupMembershipResult(
        username=validated_username,
        group_name=validated_group_name,
        command=command,
        command_result=result,
        changed=not result.dry_run,
    )


def remove_group_membership(
    username: str,
    group_name: str,
    *,
    verify_absence: bool = False,
    executor: CommandExecutor,
    actor: str = "system",
    audit: GroupAuditLogger | None = None,
) -> RemoveGroupMembershipResult:
    """Safely remove a Linux user from one Linux group."""
    validated_username = validate_username(username)
    validated_group_name = validate_group_name(group_name)
    command = ("gpasswd", "-d", validated_username, validated_group_name)
    planned_dry_run = not bool(getattr(executor, "enable_real_execution", False))
    if audit is not None:
        audit.group_membership_removal_planned(
            actor=actor,
            username=validated_username,
            group_name=validated_group_name,
            dry_run=planned_dry_run,
        )

    if not planned_dry_run:
        ensure_user_exists(validated_username, executor=executor)
        ensure_group_exists(validated_group_name, executor=executor)
        memberships = membership_result(validated_username, executor=executor)
        if verify_absence and (memberships.dry_run or memberships.returncode or not memberships.stdout.strip()):
            raise GroupManagementError("Unable to verify current Linux membership")
        if validated_group_name not in memberships.stdout.split():
            if audit is not None:
                audit.group_membership_removal_executed(
                    actor=actor,
                    username=validated_username,
                    group_name=validated_group_name,
                    dry_run=False,
                    result="already_absent",
                    command=memberships.args,
                )
            return RemoveGroupMembershipResult(
                username=validated_username,
                group_name=validated_group_name,
                command=memberships.args,
                command_result=memberships,
                changed=False,
                already_absent=True,
            )

    try:
        result = executor.run(command)
        if verify_absence and not planned_dry_run:
            verify_membership_removed(validated_username, validated_group_name, executor)
    except CommandFailedError as exc:
        if group_membership_already_absent(exc.result):
            if verify_absence and not planned_dry_run:
                verify_membership_removed(validated_username, validated_group_name, executor)
            if audit is not None:
                audit.group_membership_removal_executed(
                    actor=actor,
                    username=validated_username,
                    group_name=validated_group_name,
                    dry_run=False,
                    result="already_absent",
                    command=command,
                )
            return RemoveGroupMembershipResult(
                username=validated_username,
                group_name=validated_group_name,
                command=command,
                command_result=exc.result,
                changed=False,
                already_absent=True,
            )
        if group_permission_denied(exc.result):
            raise GroupPermissionError(
                f"permission denied removing user {validated_username} from group {validated_group_name}; "
                "run the worker with sufficient privileges. sudo is not supported yet."
            ) from exc
        raise

    if audit is not None:
        audit.group_membership_removal_executed(
            actor=actor,
            username=validated_username,
            group_name=validated_group_name,
            dry_run=result.dry_run,
            result="planned" if result.dry_run else "succeeded",
            command=command,
        )
    return RemoveGroupMembershipResult(
        username=validated_username,
        group_name=validated_group_name,
        command=command,
        command_result=result,
        changed=not result.dry_run,
    )


def validate_username(username: str) -> str:
    """Validate a Linux username for membership management."""
    try:
        return validate_linux_username(username)
    except ValidationError as exc:
        raise GroupManagementError(str(exc)) from exc


def validate_group_name(group_name: str) -> str:
    """Validate a Linux group name for group creation."""
    try:
        return validate_linux_group_name(group_name)
    except ValidationError as exc:
        raise GroupManagementError(str(exc)) from exc


def group_already_exists(result: CommandResult) -> bool:
    """Return whether groupadd reported an existing group."""
    output = f"{result.stdout}\n{result.stderr}".lower()
    return result.exit_code != 0 and "already exists" in output


def existing_group_result(group_name: str, *, executor: CommandExecutor) -> CommandResult | None:
    """Return getent result when a group already exists."""
    command = ("getent", "group", group_name)
    try:
        return executor.run(command)
    except CommandFailedError:
        return None


def ensure_user_exists(username: str, *, executor: CommandExecutor) -> CommandResult:
    """Return getent passwd result or raise when the user is missing."""
    command = ("getent", "passwd", username)
    try:
        return executor.run(command)
    except CommandFailedError as exc:
        raise GroupManagementError(f"user does not exist: {username}") from exc


def ensure_group_exists(group_name: str, *, executor: CommandExecutor) -> CommandResult:
    """Return getent group result or raise when the group is missing."""
    command = ("getent", "group", group_name)
    try:
        return executor.run(command)
    except CommandFailedError as exc:
        raise GroupManagementError(f"group does not exist: {group_name}") from exc


def verify_membership_removed(username: str, group: str, executor: CommandExecutor) -> None:
    memberships = membership_result(username, executor=executor)
    if memberships.dry_run or memberships.returncode or not memberships.stdout.strip() or group in memberships.stdout.split():
        raise GroupManagementError(f"Could not verify removal of {username} from {group}")


def membership_result(username: str, *, executor: CommandExecutor) -> CommandResult:
    """Return current group names for a user."""
    command = ("id", "-nG", username)
    try:
        return executor.run(command)
    except CommandFailedError as exc:
        raise GroupManagementError(f"could not read group memberships for user: {username}") from exc


def group_permission_denied(result: CommandResult) -> bool:
    """Return whether groupadd failed because the process lacks privileges."""
    output = f"{result.stdout}\n{result.stderr}".lower()
    permission_markers = (
        "permission denied",
        "cannot lock",
        "unable to lock",
        "operation not permitted",
        "not authorized",
        "permission",
    )
    return result.exit_code != 0 and any(marker in output for marker in permission_markers)


def group_membership_already_absent(result: CommandResult) -> bool:
    """Return whether gpasswd reported an already-absent membership."""
    output = f"{result.stdout}\n{result.stderr}".lower()
    absent_markers = (
        "is not a member",
        "not a member",
        "isn't a member",
    )
    return result.exit_code != 0 and any(marker in output for marker in absent_markers)
