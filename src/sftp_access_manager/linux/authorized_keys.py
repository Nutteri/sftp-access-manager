"""Managed authorized_keys synchronization."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from sftp_access_manager.core.validators import validate_linux_username
from sftp_access_manager.errors.validation import ValidationError
from sftp_access_manager.linux.executor import (
    AtomicFileUpdateResult,
    CommandExecutor,
    CommandFailedError,
    CommandResult,
    atomic_write_text_file,
)
from sftp_access_manager.linux.inventory import (
    FilesystemMetadata,
    LinuxInventoryError,
    LinuxInventoryService,
    LinuxUserInventory,
    authorized_keys_path_for_user,
    parse_authorized_keys,
    parse_stat,
    validate_managed_inventory_path,
)

AUTHORIZED_KEYS_FILE_MODE = 0o600
AUTHORIZED_KEYS_DIRECTORY_MODE = 0o700
AUTHORIZED_KEYS_TARGET_PATH_TEMPLATE = "managed-account://{username}/authorized_keys"


class AuthorizedKeysManagementError(Exception):
    """Raised when authorized_keys synchronization cannot safely continue."""


@dataclass(frozen=True, slots=True)
class AuthorizedKeysSyncResult:
    """Result of one managed authorized_keys synchronization."""

    username: str
    path: str
    directory_path: str
    desired_key_count: int
    preserved_key_count: int
    changed: bool
    atomic_update: AtomicFileUpdateResult | None


@dataclass(frozen=True, slots=True)
class AuthorizedKeyRemovalResult:
    """Result of one managed authorized_keys removal."""

    username: str
    path: str
    directory_path: str
    public_key: str
    changed: bool
    already_absent: bool
    preserved_key_count: int
    atomic_update: AtomicFileUpdateResult | None


def ensure_authorized_keys(
    username: str,
    desired_keys: Sequence[object],
    *,
    executor: CommandExecutor,
    managed_roots: Sequence[str],
    target_path: str | None = None,
    actor: str = "system",
    audit: object | None = None,
) -> AuthorizedKeysSyncResult:
    """Safely merge desired public keys into one managed user's authorized_keys.

    Valid unmanaged public-key lines already present in the file are preserved.
    Malformed existing lines fail closed instead of being silently rewritten.
    """
    _ = actor, audit
    validated_username = validate_username(username)
    user = LinuxInventoryService(executor).user(validated_username)
    path = managed_authorized_keys_path(user, managed_roots=managed_roots)
    validate_target_path(target_path, username=validated_username)
    directory_path = validate_authorized_keys_directory(path, managed_roots=managed_roots)
    normalized_desired_keys = normalize_desired_public_keys(desired_keys)

    executor.run(("mkdir", "-p", directory_path))
    executor.run(("chown", f"{validated_username}:{user.gid}", directory_path))
    executor.run(("chmod", f"{AUTHORIZED_KEYS_DIRECTORY_MODE:04o}", directory_path))

    existing_content = read_existing_authorized_keys(path, executor=executor)
    merged_content, preserved_key_count = merged_authorized_keys_content(
        existing_content,
        normalized_desired_keys,
    )

    current_content = existing_content if existing_content is not None else ""
    atomic_update = None
    changed = current_content != merged_content
    if changed:
        atomic_update = executor_atomic_write_text_file(
            executor,
            path,
            merged_content,
            mode=AUTHORIZED_KEYS_FILE_MODE,
        )

    executor.run(("chown", f"{validated_username}:{user.gid}", path))
    executor.run(("chmod", f"{AUTHORIZED_KEYS_FILE_MODE:04o}", path))
    verify_authorized_keys_metadata(
        path,
        executor=executor,
        expected_owner=validated_username,
        expected_mode=AUTHORIZED_KEYS_FILE_MODE,
        expected_file_type="regular file",
    )
    verify_authorized_keys_metadata(
        directory_path,
        executor=executor,
        expected_owner=validated_username,
        expected_mode=AUTHORIZED_KEYS_DIRECTORY_MODE,
        expected_file_type="directory",
    )
    return AuthorizedKeysSyncResult(
        username=validated_username,
        path=path,
        directory_path=directory_path,
        desired_key_count=len(normalized_desired_keys),
        preserved_key_count=preserved_key_count,
        changed=changed,
        atomic_update=atomic_update,
    )


def remove_authorized_key(
    username: str,
    public_key: str,
    *,
    executor: CommandExecutor,
    managed_roots: Sequence[str],
    target_path: str | None = None,
    actor: str = "system",
    audit: object | None = None,
) -> AuthorizedKeyRemovalResult:
    """Safely remove one managed public key from a managed user's authorized_keys.

    Other valid public-key lines are preserved. Missing files or absent target
    keys are treated as idempotent success. Malformed existing content fails
    closed instead of being rewritten.
    """
    _ = actor, audit
    validated_username = validate_username(username)
    user = LinuxInventoryService(executor).user(validated_username)
    path = managed_authorized_keys_path(user, managed_roots=managed_roots)
    validate_target_path(target_path, username=validated_username)
    directory_path = validate_authorized_keys_directory(path, managed_roots=managed_roots)
    normalized_public_key = normalize_public_key_line(public_key.strip())

    existing_content = read_existing_authorized_keys(path, executor=executor)
    if existing_content is None:
        return AuthorizedKeyRemovalResult(
            username=validated_username,
            path=path,
            directory_path=directory_path,
            public_key=normalized_public_key,
            changed=False,
            already_absent=True,
            preserved_key_count=0,
            atomic_update=None,
        )

    updated_content, removed, preserved_key_count = authorized_keys_content_without_key(
        existing_content,
        normalized_public_key,
    )
    atomic_update = None
    if removed:
        atomic_update = executor_atomic_write_text_file(
            executor,
            path,
            updated_content,
            mode=AUTHORIZED_KEYS_FILE_MODE,
        )
        executor.run(("chown", f"{validated_username}:{user.gid}", path))
        executor.run(("chmod", f"{AUTHORIZED_KEYS_FILE_MODE:04o}", path))

    verify_authorized_keys_metadata(
        path,
        executor=executor,
        expected_owner=validated_username,
        expected_mode=AUTHORIZED_KEYS_FILE_MODE,
        expected_file_type="regular file",
    )
    verify_authorized_keys_metadata(
        directory_path,
        executor=executor,
        expected_owner=validated_username,
        expected_mode=AUTHORIZED_KEYS_DIRECTORY_MODE,
        expected_file_type="directory",
    )
    return AuthorizedKeyRemovalResult(
        username=validated_username,
        path=path,
        directory_path=directory_path,
        public_key=normalized_public_key,
        changed=removed,
        already_absent=not removed,
        preserved_key_count=preserved_key_count,
        atomic_update=atomic_update,
    )


def validate_username(username: str) -> str:
    """Validate the target Linux username."""
    try:
        return validate_linux_username(username)
    except ValidationError as exc:
        raise AuthorizedKeysManagementError(str(exc)) from exc


def managed_authorized_keys_path(user: LinuxUserInventory, *, managed_roots: Sequence[str]) -> str:
    """Return the validated authorized_keys path for a managed user."""
    try:
        return authorized_keys_path_for_user(user, managed_roots=tuple(managed_roots))
    except LinuxInventoryError as exc:
        raise AuthorizedKeysManagementError(str(exc)) from exc


def validate_authorized_keys_directory(path: str, *, managed_roots: Sequence[str]) -> str:
    """Return the validated parent .ssh directory path."""
    directory_path = str(PurePosixPath(path).parent)
    try:
        return validate_managed_inventory_path(directory_path, managed_roots=tuple(managed_roots))
    except LinuxInventoryError as exc:
        raise AuthorizedKeysManagementError(str(exc)) from exc


def validate_target_path(target_path: str | None, *, username: str) -> None:
    """Validate an optional structured target path from the planned action."""
    if target_path is None:
        return
    expected = AUTHORIZED_KEYS_TARGET_PATH_TEMPLATE.format(username=username)
    if target_path != expected:
        raise AuthorizedKeysManagementError("authorized_keys target_path does not match target_user")


def normalize_desired_public_keys(desired_keys: Sequence[object]) -> tuple[str, ...]:
    """Return sorted unique desired public-key identities."""
    normalized: set[str] = set()
    for item in desired_keys:
        if not isinstance(item, dict):
            raise AuthorizedKeysManagementError("desired_keys entries must be objects")
        reject_sensitive_desired_key_fields(item)
        public_key = item.get("public_key")
        if not isinstance(public_key, str) or not public_key.strip():
            raise AuthorizedKeysManagementError("desired key public_key is required")
        normalized.add(normalize_public_key_line(public_key.strip()))
    return tuple(sorted(normalized))


def reject_sensitive_desired_key_fields(item: dict[Any, Any]) -> None:
    """Reject private-key or secret fields in planned authorized_keys payloads."""
    forbidden = {
        str(key)
        for key in item
        if "private" in str(key).lower() or "secret" in str(key).lower() or str(key).lower() == "password"
    }
    if forbidden:
        raise AuthorizedKeysManagementError(f"desired key contains unsupported sensitive fields: {', '.join(sorted(forbidden))}")


def normalize_public_key_line(public_key: str) -> str:
    """Validate and normalize one public key without authorized_keys options."""
    keys, errors = parse_authorized_keys(public_key)
    if errors or len(keys) != 1:
        raise AuthorizedKeysManagementError("malformed SSH public key")
    return keys[0].public_key


def read_existing_authorized_keys(path: str, *, executor: CommandExecutor) -> str | None:
    """Return existing authorized_keys content, or None when the file is absent."""
    try:
        stat_result = executor.run(("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", path))
    except CommandFailedError:
        return None
    metadata = parse_filesystem_metadata(stat_result)
    if metadata.file_type != "regular file":
        raise AuthorizedKeysManagementError("authorized_keys path exists but is not a regular file")
    try:
        return executor.run(("cat", path)).stdout
    except CommandFailedError as exc:
        raise AuthorizedKeysManagementError("authorized_keys file is not readable") from exc


def merged_authorized_keys_content(
    existing_content: str | None,
    desired_public_keys: tuple[str, ...],
) -> tuple[str, int]:
    """Return content preserving unmanaged valid public keys and adding desired keys."""
    existing_content = existing_content or ""
    existing_keys, errors = parse_authorized_keys(existing_content)
    if errors:
        raise AuthorizedKeysManagementError("authorized_keys contains malformed lines")

    desired = set(desired_public_keys)
    lines: list[str] = []
    seen: set[str] = set()
    preserved_key_count = 0
    for key in existing_keys:
        if key.public_key in seen:
            continue
        seen.add(key.public_key)
        if key.public_key not in desired:
            preserved_key_count += 1
        lines.append(render_authorized_key_line(key.public_key, key.comment))

    for public_key in desired_public_keys:
        if public_key in seen:
            continue
        seen.add(public_key)
        lines.append(public_key)

    return ("\n".join(lines) + "\n") if lines else "", preserved_key_count


def authorized_keys_content_without_key(existing_content: str, public_key: str) -> tuple[str, bool, int]:
    """Return authorized_keys content after removing one public-key identity."""
    existing_keys, errors = parse_authorized_keys(existing_content)
    if errors:
        raise AuthorizedKeysManagementError("authorized_keys contains malformed lines")

    lines: list[str] = []
    seen: set[str] = set()
    removed = False
    for key in existing_keys:
        if key.public_key == public_key:
            removed = True
            continue
        if key.public_key in seen:
            continue
        seen.add(key.public_key)
        lines.append(render_authorized_key_line(key.public_key, key.comment))
    return (("\n".join(lines) + "\n") if lines else "", removed, len(lines))


def render_authorized_key_line(public_key: str, comment: str | None) -> str:
    """Render an existing key line while preventing line injection."""
    if comment is None or "\n" in comment or "\r" in comment:
        return public_key
    return f"{public_key} {comment}"


def verify_authorized_keys_metadata(
    path: str,
    *,
    executor: CommandExecutor,
    expected_owner: str,
    expected_mode: int,
    expected_file_type: str,
) -> None:
    """Verify final file or directory metadata after synchronization."""
    result = executor.run(("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", path))
    metadata = parse_filesystem_metadata(result)
    if metadata.file_type != expected_file_type:
        raise AuthorizedKeysManagementError(f"{path} is not a {expected_file_type}")
    if metadata.owner != expected_owner:
        raise AuthorizedKeysManagementError(f"{path} owner is not {expected_owner}")
    if metadata.mode != expected_mode:
        raise AuthorizedKeysManagementError(f"{path} mode is not {expected_mode:04o}")


def parse_filesystem_metadata(result: CommandResult) -> FilesystemMetadata:
    """Parse one stat command result for authorized_keys operations."""
    if result.dry_run:
        raise AuthorizedKeysManagementError("authorized_keys metadata command did not execute")
    try:
        return parse_stat(result.stdout)
    except LinuxInventoryError as exc:
        raise AuthorizedKeysManagementError(str(exc)) from exc


def executor_atomic_write_text_file(
    executor: CommandExecutor,
    path: str,
    content: str,
    *,
    mode: int,
) -> AtomicFileUpdateResult:
    """Use an executor-provided atomic writer when tests or agents model state."""
    writer = getattr(executor, "atomic_write_text_file", None)
    if writer is not None:
        result = writer(path, content, mode=mode)
        if not isinstance(result, AtomicFileUpdateResult):
            raise AuthorizedKeysManagementError("executor atomic writer returned an invalid result")
        return result
    return atomic_write_text_file(path, content, mode=mode)


def verify_personal_key(path: str, parameters: dict[str, Any], *, executor: CommandExecutor) -> None:
    """Read back the public key before allowing pickup or recording removal."""
    content = read_existing_authorized_keys(path, executor=executor)
    if content is None:
        raise AuthorizedKeysManagementError("Cannot verify personal key file")
    entries, errors = parse_authorized_keys(content)
    if errors:
        raise AuthorizedKeysManagementError("Cannot verify personal key entries")
    actual = {entry.public_key for entry in entries}
    if "desired_keys" in parameters:
        if not all(normalize_public_key_line(k["public_key"]) in actual for k in parameters["desired_keys"]):
            raise AuthorizedKeysManagementError("Personal key missing after provisioning")
    elif normalize_public_key_line(parameters["public_key"]) in actual:
        raise AuthorizedKeysManagementError("Personal key still present after removal")
