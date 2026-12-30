"""Linux user management."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Protocol

from sftp_access_manager.core.validators import normalize_posix_path, validate_linux_username
from sftp_access_manager.errors.validation import ValidationError
from sftp_access_manager.linux.executor import CommandExecutor, CommandFailedError, CommandResult


class UserManagementError(Exception):
    """Raised when user management cannot safely continue."""


class UserPermissionError(UserManagementError):
    """Raised when the process lacks permission to create Linux users."""


class UserAuditLogger(Protocol):
    """Audit surface used by user operations without database imports."""

    def user_creation_planned(self, *, actor: str, username: str, dry_run: bool) -> object:
        """Log that user creation was planned."""

    def user_creation_executed(
        self,
        *,
        actor: str,
        username: str,
        dry_run: bool,
        result: str,
        command: Sequence[str],
    ) -> object:
        """Log that user creation completed."""


@dataclass(frozen=True, slots=True)
class EnsureUserResult:
    """Result of an ensure-user operation."""

    username: str
    command: tuple[str, ...]
    command_result: CommandResult
    created: bool
    already_exists: bool = False


def ensure_user(
    username: str,
    *,
    executor: CommandExecutor,
    shell: str = "/sbin/nologin",
    home: str | None = None,
    create_home: bool = False,
    actor: str = "system",
    audit: UserAuditLogger | None = None,
) -> EnsureUserResult:
    """Safely ensure a Linux user exists."""
    validated_username = validate_username(username)
    validated_shell = validate_absolute_path(shell, field_name="shell")
    validated_home = None if home is None else validate_absolute_path(home, field_name="home")
    command = useradd_command(
        validated_username,
        shell=validated_shell,
        home=validated_home,
        create_home=create_home,
    )
    planned_dry_run = not bool(getattr(executor, "enable_real_execution", False))
    if audit is not None:
        audit.user_creation_planned(actor=actor, username=validated_username, dry_run=planned_dry_run)

    if not planned_dry_run:
        existing_user = existing_user_result(validated_username, executor=executor)
        if existing_user is not None:
            if audit is not None:
                audit.user_creation_executed(
                    actor=actor,
                    username=validated_username,
                    dry_run=False,
                    result="already_exists",
                    command=existing_user.args,
                )
            return EnsureUserResult(
                username=validated_username,
                command=existing_user.args,
                command_result=existing_user,
                created=False,
                already_exists=True,
            )

    try:
        result = executor.run(command)
    except CommandFailedError as exc:
        if user_permission_denied(exc.result):
            raise UserPermissionError(
                f"permission denied creating user {validated_username}; "
                "run the worker as root or with sufficient privileges. sudo is not supported yet."
            ) from exc
        if not user_already_exists(exc.result):
            raise
        if audit is not None:
            audit.user_creation_executed(
                actor=actor,
                username=validated_username,
                dry_run=False,
                result="already_exists",
                command=command,
            )
        return EnsureUserResult(
            username=validated_username,
            command=command,
            command_result=exc.result,
            created=False,
            already_exists=True,
        )

    if audit is not None:
        audit.user_creation_executed(
            actor=actor,
            username=validated_username,
            dry_run=result.dry_run,
            result="planned" if result.dry_run else "succeeded",
            command=command,
        )
    return EnsureUserResult(
        username=validated_username,
        command=command,
        command_result=result,
        created=not result.dry_run,
    )


def useradd_command(
    username: str,
    *,
    shell: str,
    home: str | None,
    create_home: bool,
) -> tuple[str, ...]:
    """Build the supported useradd argv."""
    command = ["useradd", "--shell", shell]
    if home is not None:
        command.extend(("--home-dir", home))
    command.append("--create-home" if create_home else "--no-create-home")
    command.append(username)
    return tuple(command)


def validate_username(username: str) -> str:
    """Validate a Linux username for user creation."""
    try:
        return validate_linux_username(username)
    except ValidationError as exc:
        raise UserManagementError(str(exc)) from exc


def validate_absolute_path(path: str, *, field_name: str) -> str:
    """Validate absolute normalized path arguments for useradd."""
    try:
        normalized = normalize_posix_path(path, field_name=field_name)
    except ValidationError as exc:
        raise UserManagementError(str(exc)) from exc
    if normalized == PurePosixPath("/"):
        raise UserManagementError(f"{field_name} cannot be filesystem root")
    return str(normalized)


def existing_user_result(username: str, *, executor: CommandExecutor) -> CommandResult | None:
    """Return getent result when a user already exists."""
    command = ("getent", "passwd", username)
    try:
        return executor.run(command)
    except CommandFailedError:
        return None


def user_already_exists(result: CommandResult) -> bool:
    """Return whether useradd reported an existing user."""
    output = f"{result.stdout}\n{result.stderr}".lower()
    return result.exit_code != 0 and "already exists" in output


def user_permission_denied(result: CommandResult) -> bool:
    """Return whether useradd failed because the process lacks privileges."""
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
