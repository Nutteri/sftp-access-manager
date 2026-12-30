"""Numeric Linux identity and directory ACL snapshots for read-only access checks."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
import re
import stat

from sftp_access_manager.core.validators import validate_linux_username
from sftp_access_manager.errors.validation import ValidationError
from sftp_access_manager.linux.executor import CommandExecutionError, CommandExecutor
from sftp_access_manager.linux.inventory import LinuxInventoryError, normalize_inventory_path, parse_passwd


@dataclass(frozen=True, slots=True)
class Identity:
    uid: int
    primary_gid: int
    groups: frozenset[int]


@dataclass(frozen=True, slots=True)
class DirectoryACL:
    path: str
    uid: int
    gid: int
    mode: int
    entries: dict[tuple[str, int | None], int]


def parse_access_acl(output: str, mode: int) -> dict[tuple[str, int | None], int]:
    """Accept only a complete access ACL matching the observed mode bits."""
    entries: dict[tuple[str, int | None], int] = {}
    for line in output.splitlines():
        if not line.strip() or line.startswith("default:"):
            continue
        match = re.fullmatch(r"(user|group|other|mask):([0-9]*):([r-][w-][x-])", line)
        if not match:
            raise LinuxInventoryError("Invalid numeric access ACL")
        kind, qualifier, permissions = match.groups()
        key = (kind, int(qualifier) if qualifier else None)
        if key in entries or (qualifier and kind in ("mask", "other")):
            raise LinuxInventoryError("Ambiguous access ACL")
        entries[key] = sum(bit for bit, char in zip((4, 2, 1), permissions, strict=True) if char != "-")
    mask = entries.get(("mask", None))
    if (any((kind, None) not in entries for kind in ("user", "group", "other"))
            or (mask is None and any(q is not None for _, q in entries))):
        raise LinuxInventoryError("Incomplete access ACL")
    group_bits = entries["group", None] if mask is None else mask
    if mode & 0o777 != (entries["user", None] << 6 | group_bits << 3 | entries["other", None]):
        raise LinuxInventoryError("Mode and access ACL disagree")
    return entries


class AccessInventory:
    """Cache snapshots only for a single verification run."""

    def __init__(self, executor: CommandExecutor, roots: tuple[str, ...]) -> None:
        self.executor = executor
        self.roots = roots
        self.directories: dict[str, DirectoryACL] = {}
        self.identities: dict[str, Identity] = {}
        self.labels: dict[int, str] = {}

    def _read(self, *args: str) -> str:
        try:
            result = self.executor.run(args)
        except (CommandExecutionError, OSError) as exc:
            raise LinuxInventoryError(f"Unable to read {args[0]} inventory") from exc
        if result.dry_run or result.returncode or not result.stdout.strip():
            raise LinuxInventoryError(f"Unavailable {args[0]} inventory")
        return result.stdout.strip()

    def identity(self, username: str) -> Identity:
        if username in self.identities:
            return self.identities[username]
        try:
            validate_linux_username(username)
        except ValidationError as exc:
            raise LinuxInventoryError("Unsupported account name") from exc
        users = parse_passwd(self._read("getent", "passwd", username))
        if len(users) != 1 or users[0].username != username or users[0].uid <= 0 or users[0].gid < 0:
            raise LinuxInventoryError("Missing or privileged identity")
        user = users[0]
        groups = self._read("getent", "initgroups", username).split()
        if len(groups) < 2 or groups[0] != username or not all(g.isdecimal() for g in groups[1:]):
            raise LinuxInventoryError("Incomplete supplementary groups")
        identity = Identity(user.uid, user.gid, frozenset({user.gid, *map(int, groups[1:])}))
        self.identities[username] = identity
        return identity

    def group_label(self, gid: int) -> str:
        if gid not in self.labels:
            try:
                fields = self._read("getent", "group", str(gid)).split(":")
                name = fields[0] if len(fields) == 4 and fields[2] == str(gid) else ""
            except LinuxInventoryError:
                name = ""
            self.labels[gid] = name
        return self.labels[gid]

    def chain(self, path: str) -> tuple[DirectoryACL, ...]:
        """Walk only the ancestor chain, stopping before reading any symlink target."""
        target = PurePosixPath(normalize_inventory_path(path))
        if str(target) != path or not any(PurePosixPath(normalize_inventory_path(root)) in target.parents
                                          for root in self.roots):
            raise LinuxInventoryError("Folder outside managed scope")
        return tuple(self._directory(str(part)) for part in (*reversed(target.parents), target))

    def _directory(self, path: str) -> DirectoryACL:
        if path in self.directories:
            return self.directories[path]
        command = ("stat", "-c", "%f:%u:%g:%d:%i:%z", "--", path)
        snapshot = self._read(*command)
        parts = snapshot.split(":", 5)
        if len(parts) != 6 or not all(field.isdecimal() for field in parts[1:5]):
            raise LinuxInventoryError("Invalid directory metadata")
        mode = int(parts[0], 16)
        if not stat.S_ISDIR(mode):
            raise LinuxInventoryError("Unsafe path component or non-directory")
        output = self._read("getfacl", "--numeric", "--access", "--omit-header", "--no-effective",
                            "--absolute-names", "--", path)
        if self._read(*command) != snapshot:
            raise LinuxInventoryError("Directory changed during verification")
        directory = DirectoryACL(path, int(parts[1]), int(parts[2]), stat.S_IMODE(mode), parse_access_acl(output, mode))
        self.directories[path] = directory
        return directory
