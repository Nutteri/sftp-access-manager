"""Read-only Linux inventory collection and parsing."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re

from sftp_access_manager.linux.executor import (
    CommandExecutionError,
    CommandExecutor,
    CommandFailedError,
    CommandResult,
    DryRunCommandExecutor,
)

_SSH_PUBLIC_KEY_PATTERN = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521))\s+[A-Za-z0-9+/]+={0,3}(?:\s+(?P<comment>.*))?$"
)


class LinuxInventoryError(Exception):
    """Raised when Linux inventory cannot be collected or parsed."""


class MissingInventoryPath(LinuxInventoryError):
    """Only a confirmed absent path may produce a create-directory plan."""


@dataclass(frozen=True, slots=True)
class LinuxUserInventory:
    """Linux user inventory record."""

    username: str
    uid: int
    gid: int
    gecos: str
    home: str
    shell: str


@dataclass(frozen=True, slots=True)
class LinuxGroupInventory:
    """Linux group inventory record."""

    name: str
    gid: int
    members: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FilesystemMetadata:
    """Filesystem metadata inventory record."""

    path: str
    file_type: str
    owner: str
    group: str
    mode: int
    size: int


@dataclass(frozen=True, slots=True)
class PosixAclEntry:
    """POSIX ACL inventory record."""

    path: str
    entry_type: str
    qualifier: str | None
    permissions: str
    default: bool = False


@dataclass(frozen=True, slots=True)
class ManagedDirectoryInventory:
    """Read-only observed state for one managed directory."""

    path: str
    exists: bool
    metadata: FilesystemMetadata | None = None
    acl_entries: tuple[PosixAclEntry, ...] = ()
    acl_error: str | None = None


@dataclass(frozen=True, slots=True)
class AuthorizedKeyEntry:
    """One parsed authorized_keys public key entry."""

    line_number: int
    key_type: str
    public_key: str
    fingerprint: str | None = None
    comment: str | None = None


@dataclass(frozen=True, slots=True)
class AuthorizedKeyParseError:
    """One malformed authorized_keys line."""

    line_number: int
    line: str
    message: str


@dataclass(frozen=True, slots=True)
class AuthorizedKeysInventory:
    """Read-only authorized_keys inventory for one managed user."""

    username: str
    path: str
    file_exists: bool
    readable: bool
    keys: tuple[AuthorizedKeyEntry, ...]
    parse_errors: tuple[AuthorizedKeyParseError, ...]
    absence_confirmed: bool = False


@dataclass(frozen=True, slots=True)
class SelinuxInventory:
    """SELinux status and optional path context."""

    enabled: bool
    status: str
    mode: str | None
    policy: str | None
    path: str | None = None
    context: str | None = None


class LinuxInventoryService:
    """Collect normalized read-only Linux inventory."""

    def __init__(self, executor: CommandExecutor | None = None, *, managed_host: bool = False) -> None:
        self.executor = executor or DryRunCommandExecutor()
        self.managed_host = managed_host

    def users(self) -> tuple[LinuxUserInventory, ...]:
        """Return Linux users from getent passwd output."""
        result = self.executor.run(("getent", "passwd"))
        ensure_success(result)
        return parse_passwd(result.stdout)

    def groups(self) -> tuple[LinuxGroupInventory, ...]:
        """Return Linux groups from getent group output."""
        result = self.executor.run(("getent", "group"))
        ensure_success(result)
        return parse_group(result.stdout)

    def filesystem(self, path: str = "/srv/sftp") -> FilesystemMetadata:
        """Return filesystem metadata for a path."""
        normalized_path = normalize_inventory_path(path)
        result = self._run_inventory_command(("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", normalized_path))
        if result is None:
            raise LinuxInventoryError("No stat result")
        # Only an executed, single-path stat with an unambiguous C-locale
        # absence diagnostic can justify a directory creation proposal.
        diagnostic = result.stderr.rstrip()
        if (not result.dry_run and result.returncode == 1 and not result.stdout
                and len(diagnostic.splitlines()) == 1 and diagnostic.endswith(": No such file or directory")):
            raise MissingInventoryPath(normalized_path)
        ensure_success(result)
        return parse_stat(result.stdout)

    def acls(self, path: str = "/srv/sftp", *, compare_masks: bool = False) -> tuple[PosixAclEntry, ...]:
        """Return POSIX ACLs for a path."""
        normalized_path = normalize_inventory_path(path)
        result = self.executor.run(("getfacl", "--absolute-names", normalized_path))
        ensure_success(result)
        # Only the mask-aware health projection can safely handle effective annotations.
        output = result.stdout
        if compare_masks:
            output = re.sub(r"[ \t]+#effective:[r-][w-][x-][ \t]*$", "", output, flags=re.MULTILINE)
        return parse_getfacl(output)

    def managed_directory(
        self,
        path: str,
        *,
        managed_roots: tuple[str, ...] | list[str],
    ) -> ManagedDirectoryInventory:
        """Return observed metadata and ACL state for one managed directory."""
        normalized_path = validate_managed_inventory_path(path, managed_roots=managed_roots)
        stat_result = self._run_inventory_command(("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", normalized_path))
        if stat_result is None or stat_result.returncode != 0:
            return ManagedDirectoryInventory(path=normalized_path, exists=False)

        metadata = parse_stat(stat_result.stdout)
        try:
            if metadata.file_type == "symbolic link":
                raise LinuxInventoryError("refusing to follow a symbolic link")
            entries = self.acls(normalized_path)
        except (LinuxInventoryError, CommandExecutionError) as exc:
            return ManagedDirectoryInventory(
                path=normalized_path,
                exists=True,
                metadata=metadata,
                acl_error=str(exc) or "ACL inventory unavailable",
            )
        return ManagedDirectoryInventory(
            path=normalized_path,
            exists=True,
            metadata=metadata,
            acl_entries=entries,
        )

    def authorized_keys(self, username: str, *, managed_roots: tuple[str, ...] | list[str]) -> AuthorizedKeysInventory:
        """Return read-only authorized_keys inventory for a managed user."""
        user = self.user(username)
        if self.managed_host:
            from sftp_access_manager.core.host_layout import HostRoot
            if len(managed_roots) != 1:
                raise LinuxInventoryError("Expected one managed host root")
            path = HostRoot(managed_roots[0]).key_file(username)
        else:
            path = authorized_keys_path_for_user(user, managed_roots=managed_roots)
        stat_result = self._run_inventory_command(("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", path))
        if stat_result is None or stat_result.returncode != 0:
            return AuthorizedKeysInventory(
                username=user.username,
                path=path,
                file_exists=False,
                absence_confirmed=bool(stat_result and not stat_result.dry_run and stat_result.returncode == 1
                                       and not stat_result.stdout and len(stat_result.stderr.rstrip().splitlines()) == 1
                                       and stat_result.stderr.rstrip().endswith(": No such file or directory")),
                readable=False,
                keys=(),
                parse_errors=(),
            )

        metadata = parse_stat(stat_result.stdout)
        if metadata.file_type != "regular file":
            return AuthorizedKeysInventory(
                username=user.username,
                path=path,
                file_exists=True,
                readable=False,
                keys=(),
                parse_errors=(
                    AuthorizedKeyParseError(line_number=0, line="", message="authorized_keys is not a regular file"),
                ),
            )

        cat_result = self._run_inventory_command(("cat", path))
        if cat_result is None or cat_result.returncode != 0:
            return AuthorizedKeysInventory(
                username=user.username,
                path=path,
                file_exists=True,
                readable=False,
                keys=(),
                parse_errors=(),
            )

        parsed_keys, parse_errors = parse_authorized_keys(cat_result.stdout)
        return AuthorizedKeysInventory(
            username=user.username,
            path=path,
            file_exists=True,
            readable=True,
            keys=parsed_keys,
            parse_errors=parse_errors,
        )

    def user(self, username: str) -> LinuxUserInventory:
        """Return one Linux user from getent passwd username output."""
        result = self.executor.run(("getent", "passwd", username))
        ensure_success(result)
        users = parse_passwd(result.stdout)
        if len(users) != 1 or users[0].username != username:
            raise LinuxInventoryError(f"user inventory mismatch: {username}")
        return users[0]

    def _run_inventory_command(self, args: tuple[str, ...]) -> CommandResult | None:
        try:
            return self.executor.run(args)
        except CommandFailedError as exc:
            return exc.result

    def selinux(self, path: str | None = None) -> SelinuxInventory:
        """Return SELinux status and optional path context."""
        status_result = self.executor.run(("sestatus",))
        ensure_success(status_result)
        status = parse_sestatus(status_result.stdout)
        if path is None:
            return status

        normalized_path = normalize_inventory_path(path)
        context_result = self.executor.run(("ls", "-Zd", normalized_path))
        ensure_success(context_result)
        return SelinuxInventory(
            enabled=status.enabled,
            status=status.status,
            mode=status.mode,
            policy=status.policy,
            path=normalized_path,
            context=parse_selinux_context(context_result.stdout, normalized_path),
        )


def ensure_success(result: CommandResult) -> None:
    """Validate command result before parsing."""
    if result.dry_run:
        raise LinuxInventoryError("inventory command did not execute; executor is in dry-run mode")
    if result.returncode != 0:
        raise LinuxInventoryError(result.stderr or f"inventory command failed: {' '.join(result.args)}")
    if not result.stdout.strip():
        raise LinuxInventoryError(f"inventory command returned no output: {' '.join(result.args)}")


def normalize_inventory_path(path: str) -> str:
    """Normalize an absolute POSIX path for read-only inventory commands."""
    if not path:
        raise LinuxInventoryError("path is required")
    if "\x00" in path or any(ord(character) < 32 for character in path):
        raise LinuxInventoryError("path contains unsafe control characters")
    parsed = PurePosixPath(path)
    if not parsed.is_absolute():
        raise LinuxInventoryError("path must be absolute")
    normalized_parts: list[str] = []
    for part in parsed.parts:
        if part in ("", "/", "."):
            continue
        if part == "..":
            if not normalized_parts:
                raise LinuxInventoryError("path must not escape filesystem root")
            normalized_parts.pop()
            continue
        normalized_parts.append(part)
    normalized = PurePosixPath("/", *normalized_parts)
    if normalized != parsed:
        raise LinuxInventoryError("path must already be normalized")
    return str(normalized)


def authorized_keys_path_for_user(user: LinuxUserInventory, *, managed_roots: tuple[str, ...] | list[str]) -> str:
    """Derive and validate a managed user's authorized_keys path."""
    home = normalize_inventory_path(user.home)
    path = normalize_inventory_path(str(PurePosixPath(home, ".ssh", "authorized_keys")))
    validate_managed_inventory_path(path, managed_roots=managed_roots)
    return path


def validate_managed_inventory_path(path: str, *, managed_roots: tuple[str, ...] | list[str]) -> str:
    """Validate a read-only inventory path stays under configured managed roots."""
    normalized_path = normalize_inventory_path(path)
    normalized_roots = tuple(normalize_inventory_path(root) for root in managed_roots)
    if not normalized_roots:
        raise LinuxInventoryError("at least one managed root is required")
    target = Path(normalized_path)
    for root in normalized_roots:
        root_path = Path(root)
        if _is_relative_to(target, root_path) and target != root_path:
            validate_optional_symlink_boundary(target, root_path)
            return normalized_path
    raise LinuxInventoryError("path is outside configured managed roots")


def validate_optional_symlink_boundary(target: Path, root: Path) -> None:
    """Reject symlink escape when the managed root exists locally."""
    if not root.exists():
        return
    resolved_root = root.resolve(strict=True)
    existing = target
    while not existing.exists():
        if existing == existing.parent:
            return
        existing = existing.parent
    resolved_existing = existing.resolve(strict=True)
    if not _is_relative_to(resolved_existing, resolved_root):
        raise LinuxInventoryError("path escapes managed root through a symlink")
    if target.exists() and target.is_symlink():
        raise LinuxInventoryError("authorized_keys path must not be a symlink")


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def parse_passwd(output: str) -> tuple[LinuxUserInventory, ...]:
    """Parse getent passwd output."""
    users: list[LinuxUserInventory] = []
    for line_number, line in enumerate(nonempty_lines(output), start=1):
        parts = line.split(":")
        if len(parts) != 7:
            raise LinuxInventoryError(f"invalid passwd line {line_number}")
        username, _, uid, gid, gecos, home, shell = parts
        users.append(
            LinuxUserInventory(
                username=require_text(username, "username"),
                uid=parse_int(uid, "uid"),
                gid=parse_int(gid, "gid"),
                gecos=gecos,
                home=require_absolute_path(home, "home"),
                shell=require_absolute_path(shell, "shell"),
            )
        )
    return tuple(sorted(users, key=lambda user: user.username))


def parse_authorized_keys(output: str) -> tuple[tuple[AuthorizedKeyEntry, ...], tuple[AuthorizedKeyParseError, ...]]:
    """Parse authorized_keys content into public key entries and parse errors."""
    keys: list[AuthorizedKeyEntry] = []
    errors: list[AuthorizedKeyParseError] = []
    for line_number, raw_line in enumerate(output.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _SSH_PUBLIC_KEY_PATTERN.fullmatch(line)
        if match is None:
            key_type = line.split(maxsplit=1)[0] if line.split() else ""
            message = f"unsupported or malformed authorized_keys line: {key_type}" if key_type else "malformed authorized_keys line"
            errors.append(AuthorizedKeyParseError(line_number=line_number, line=line, message=message))
            continue
        key_type, key_body = line.split(maxsplit=2)[:2]
        keys.append(
            AuthorizedKeyEntry(
                line_number=line_number,
                key_type=key_type,
                public_key=f"{key_type} {key_body}",
                comment=match.group("comment") or None,
            )
        )
    return tuple(keys), tuple(errors)


def parse_group(output: str) -> tuple[LinuxGroupInventory, ...]:
    """Parse getent group output."""
    groups: list[LinuxGroupInventory] = []
    for line_number, line in enumerate(nonempty_lines(output), start=1):
        parts = line.split(":")
        if len(parts) != 4:
            raise LinuxInventoryError(f"invalid group line {line_number}")
        name, _, gid, members = parts
        member_tuple = tuple(member for member in members.split(",") if member)
        groups.append(
            LinuxGroupInventory(
                name=require_text(name, "group name"),
                gid=parse_int(gid, "gid"),
                members=tuple(sorted(member_tuple)),
            )
        )
    return tuple(sorted(groups, key=lambda group: group.name))


def parse_stat(output: str) -> FilesystemMetadata:
    """Parse stat metadata output."""
    lines = nonempty_lines(output)
    if len(lines) != 1:
        raise LinuxInventoryError("stat output must contain exactly one line")
    parts = lines[0].split("\t")
    if len(parts) != 6:
        raise LinuxInventoryError("invalid stat output")
    path, file_type, owner, group, mode, size = parts
    return FilesystemMetadata(
        path=require_absolute_path(path, "path"),
        file_type="regular file" if file_type == "regular empty file" else require_text(file_type, "file type"),
        owner=require_text(owner, "owner"),
        group=require_text(group, "group"),
        mode=parse_octal_mode(mode),
        size=parse_int(size, "size"),
    )


def parse_getfacl(output: str) -> tuple[PosixAclEntry, ...]:
    """Parse getfacl output."""
    path: str | None = None
    entries: list[PosixAclEntry] = []
    for line in nonempty_lines(output):
        if line.startswith("# file:"):
            path = require_absolute_path(line.removeprefix("# file:").strip(), "acl file")
            continue
        if line.startswith("#"):
            continue
        if path is None:
            raise LinuxInventoryError("ACL output missing file header")
        entries.append(parse_acl_entry(line, path))
    if path is None:
        raise LinuxInventoryError("ACL output missing file header")
    return tuple(entries)


def parse_acl_entry(line: str, path: str) -> PosixAclEntry:
    """Parse one getfacl ACL entry."""
    default = False
    if line.startswith("default:"):
        default = True
        line = line.removeprefix("default:")
    parts = line.split(":")
    if len(parts) != 3:
        raise LinuxInventoryError(f"invalid ACL entry: {line}")
    entry_type, qualifier, permissions = parts
    if entry_type not in {"user", "group", "mask", "other"}:
        raise LinuxInventoryError(f"invalid ACL entry type: {entry_type}")
    if len(permissions) != 3 or any(character not in "rwx-" for character in permissions):
        raise LinuxInventoryError(f"invalid ACL permissions: {permissions}")
    return PosixAclEntry(
        path=path,
        entry_type=entry_type,
        qualifier=qualifier or None,
        permissions=permissions,
        default=default,
    )


def parse_sestatus(output: str) -> SelinuxInventory:
    """Parse sestatus output."""
    values: dict[str, str] = {}
    for line in nonempty_lines(output):
        if ":" not in line:
            raise LinuxInventoryError(f"invalid sestatus line: {line}")
        key, value = line.split(":", 1)
        values[key.strip().lower()] = value.strip()
    status = values.get("selinux status")
    if status is None:
        raise LinuxInventoryError("sestatus output missing SELinux status")
    return SelinuxInventory(
        enabled=status.lower() == "enabled",
        status=status,
        mode=values.get("current mode"),
        policy=values.get("loaded policy name"),
    )


def parse_selinux_context(output: str, expected_path: str) -> str:
    """Parse ls -Zd output and return SELinux context."""
    lines = nonempty_lines(output)
    if len(lines) != 1:
        raise LinuxInventoryError("SELinux context output must contain exactly one line")
    parts = lines[0].split()
    if len(parts) < 2:
        raise LinuxInventoryError("invalid SELinux context output")
    if parts[-1] != expected_path:
        raise LinuxInventoryError("SELinux context output path mismatch")
    context = parts[-2]
    if ":" not in context:
        raise LinuxInventoryError("invalid SELinux context")
    return context


def nonempty_lines(output: str) -> list[str]:
    """Return stripped nonempty lines."""
    return [line.strip() for line in output.splitlines() if line.strip()]


def parse_int(value: str, field_name: str) -> int:
    """Parse a non-negative integer."""
    if not value.isdigit():
        raise LinuxInventoryError(f"{field_name} must be a non-negative integer")
    return int(value)


def parse_octal_mode(value: str) -> int:
    """Parse POSIX mode digits."""
    if not value or any(character not in "01234567" for character in value):
        raise LinuxInventoryError("mode must be octal digits")
    return int(value, 8)


def require_text(value: str, field_name: str) -> str:
    """Require a nonempty text value without control characters."""
    if not value or any(ord(character) < 32 for character in value):
        raise LinuxInventoryError(f"{field_name} is invalid")
    return value


def require_absolute_path(value: str, field_name: str) -> str:
    """Require an absolute normalized path."""
    try:
        return normalize_inventory_path(value)
    except LinuxInventoryError as exc:
        raise LinuxInventoryError(f"{field_name} is invalid") from exc
