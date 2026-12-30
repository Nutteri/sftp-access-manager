"""Compare desired user permissions with observed Linux directory access."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from sftp_access_manager.core.effective_access import highest_permission
from sftp_access_manager.database.models import Folder, User
from sftp_access_manager.database.repositories import AuditEventRepository, PermissionGrantRepository, RoleRepository
from sftp_access_manager.linux.access_inventory import AccessInventory, DirectoryACL, Identity
from sftp_access_manager.linux.executor import CommandExecutor
from sftp_access_manager.linux.inventory import LinuxInventoryError


@dataclass(frozen=True, slots=True)
class Match:
    source: str
    bits: int
    gid: int | None = None


@dataclass(frozen=True, slots=True)
class Operation:
    operation: str
    expected: bool
    observed: bool | None
    status: str
    explanation: str


@dataclass(frozen=True, slots=True)
class Assessment:
    folder_id: str
    path: str
    user_id: str
    username: str
    permission: str | None
    job_id: str | None
    checked_at: str
    status: str
    operations: tuple[Operation, ...]


def matches(directory: DirectoryACL, identity: Identity) -> list[Match]:
    """POSIX owner and named-user entries take precedence over group membership."""
    entries = directory.entries
    mask = entries.get(("mask", None), 7)
    if directory.uid == identity.uid:
        return [Match("directory owner", entries["user", None])]
    if ("user", identity.uid) in entries:
        return [Match(f"named user {identity.uid}", entries["user", identity.uid] & mask)]
    groups: list[Match] = []
    if directory.gid in identity.groups:
        groups.append(Match("owning group", entries["group", None] & mask, directory.gid))
    for (kind, qualifier), bits in entries.items():
        if kind == "group" and qualifier is not None and qualifier in identity.groups:
            groups.append(Match("named group", bits & mask, qualifier))
    # Even a matching group with zero permissions suppresses the other entry.
    return groups or [Match("other", entries["other", None])]


def permissions(bits: int) -> str:
    return "".join(char if bits & bit else "-" for char, bit in (("r", 4), ("w", 2), ("x", 1)))


def comparison(name: str, expected: bool, observed: bool | None, explanation: str) -> Operation:
    if observed is None:
        status = "indeterminate"
    elif expected == observed:
        status = "compliant"
    else:
        status = "unexpected_access" if observed else "missing_access"
    return Operation(name, expected, observed, status, explanation)


class FilesystemVerification:
    """One read-only inventory snapshot per batch, with separate audit findings."""

    def __init__(self, session: Session, executor: CommandExecutor, roots: tuple[str, ...]) -> None:
        self.session = session
        self.inventory = AccessInventory(executor, roots)
        self.managed = {role.linux_group for role in RoleRepository(session).list()}
        self.levels: dict[str, dict[str, list[str]]] = {}

    def _expected(self, user: User, folder: Folder) -> str | None:
        if not user.access_enabled:
            return None
        if folder.id not in self.levels:
            by_role: dict[str, list[str]] = {}
            for grant in PermissionGrantRepository(self.session).list_for_folder(folder.id):
                by_role.setdefault(grant.role_id, []).append(grant.permission.value)
            self.levels[folder.id] = by_role
        values = [p for role in user.roles for p in self.levels[folder.id].get(role.id, ())]
        return highest_permission(values) if values else None

    def _describe(self, entry: Match, identity: Identity) -> str:
        source = entry.source
        if entry.gid is not None:
            label = self.inventory.group_label(entry.gid)
            membership = "primary" if entry.gid == identity.primary_gid else "supplementary"
            managed = ("managed" if label in self.managed else "unmanaged") if label else "unresolved"
            source += f" {label or entry.gid} ({membership}, {managed})"
        return f"{source} {permissions(entry.bits)}"

    def _observe(
        self, user: User, folder: Folder, requirements: tuple[tuple[str, int, bool], ...],
    ) -> tuple[Operation, ...]:
        identity = self.inventory.identity(user.username)
        chain = self.inventory.chain(folder.path)
        for parent in chain[:-1]:
            candidates = matches(parent, identity)
            if not any(m.bits & 1 for m in candidates):
                reason = f"Traversal blocked at {parent.path} by " + ", ".join(
                    self._describe(m, identity) for m in candidates
                )
                return tuple(comparison(name, expected, False, reason) for name, _, expected in requirements)
        target = chain[-1]
        candidates = matches(target, identity)
        mask = target.entries.get(("mask", None))
        results: list[Operation] = []
        for name, needed, expected in requirements:
            # One matching group must satisfy the entire requested operation.
            allowed = [m for m in candidates if m.bits & needed == needed]
            reason = ", ".join(self._describe(m, identity) for m in allowed or candidates)
            if mask is not None and candidates[0].source not in {"directory owner", "other"}:
                reason += f" after mask {permissions(mask)}"
            results.append(comparison(name, expected, bool(allowed), reason))
        return tuple(results)

    def verify(self, user: User, folder: Folder, *, actor: str, job_id: str | None = None) -> Assessment:
        level = self._expected(user, folder)
        requirements = (("traverse", 1, level is not None), ("list", 4, level is not None),
                        ("create", 3, level in {"write", "manage"}))
        try:
            operations = self._observe(user, folder, requirements)
        except (LinuxInventoryError, ValueError, OSError):
            operations = tuple(comparison(name, expected, None, "Identity or directory inventory unavailable or unsafe")
                               for name, _, expected in requirements)
        status = next(s for s in ("unexpected_access", "missing_access", "indeterminate", "compliant")
                      if any(op.status == s for op in operations))
        report = Assessment(folder.id, folder.path, user.id, user.username, level, job_id,
                            datetime.now(UTC).isoformat(), status, operations)
        AuditEventRepository(self.session).create(
            actor=actor, action="filesystem_access_verified", target_type="folder",
            target_id=folder.id, result=status, metadata=asdict(report),
        )
        return report
