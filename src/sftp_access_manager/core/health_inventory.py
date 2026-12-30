"""Collect only scoped, normalized observations through the approved inventory service."""
from base64 import b64decode, b64encode
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Callable, TypeVar

from sftp_access_manager.core.application_services import ReadOnlyManagementError, ReadOnlyManagementService
from sftp_access_manager.core.health import Values
from sftp_access_manager.database.models import Folder, Role, User
from sftp_access_manager.linux.inventory import PosixAclEntry

T = TypeVar("T")


def attempt(fetch: Callable[[], T]) -> T | None:
    try:
        return fetch()
    except (ReadOnlyManagementError, ValueError, OSError):
        return None


def fingerprint(public_key: str) -> str:
    fields = public_key.split()
    if len(fields) < 2:
        raise ValueError("Invalid key")
    body = fields[1]
    digest = sha256(b64decode(body + "=" * (-len(body) % 4), validate=True)).digest()
    return "SHA256:" + b64encode(digest).decode().rstrip("=")


@dataclass
class Observations:
    uids: dict[str, int] = field(default_factory=dict)
    values: dict[tuple[str, str], Values] = field(default_factory=dict)
    partial: set[tuple[str, str]] = field(default_factory=set)

    def accounts(self, service: ReadOnlyManagementService, users: list[User], roles: list[Role]) -> None:
        passwd = attempt(service.get_inventory_users)
        groups = attempt(service.get_inventory_groups)
        names = {u.username for u in passwd or ()}
        valid_users = bool(passwd and len(names) == len(passwd))
        if valid_users:
            self.uids = {u.username: u.uid for u in passwd or ()}
        by_name = {g.name: g for g in groups or ()}
        valid_groups = bool(groups and len(by_name) == len(groups))
        visible = {user.username for user in users}
        primary = {u.username: u.gid for u in passwd or () if u.username in visible}
        members: dict[str, set[str]] = {}
        for role in roles:
            if not valid_groups:
                continue
            group = by_name.get(role.linux_group)
            self.values[role.id, "Group"] = ("present" if group else "absent",)
            if group:
                self.values[role.id, "Group ID"] = (str(group.gid),)
                members[role.id] = visible.intersection(group.members) | {
                    name for name, gid in primary.items() if gid == group.gid}
                if valid_users or not visible:
                    self.values[role.id, "Assigned accounts"] = tuple(sorted(members[role.id]))
        for user in users:
            if valid_groups and valid_users and user.username in names:
                self.values[user.id, "Roles"] = tuple(sorted(
                    r.name for r in roles if user.username in members.get(r.id, set())))
            if not valid_users:
                continue
            self.values[user.id, "Account"] = ("present" if user.username in names else "absent",)
            if user.username not in names:
                continue
            keys = attempt(lambda: service.get_inventory_authorized_keys(user.username))
            key = (user.id, "Authorized keys")
            if keys and keys.absence_confirmed:
                self.values[key] = ()
            elif keys and keys.readable:
                parsed = attempt(lambda: tuple(sorted(fingerprint(k.public_key) for k in keys.keys)))
                if parsed is None or keys.parse_errors:
                    self.partial.add(key)
                else:
                    self.values[key] = parsed

    def folder(self, service: ReadOnlyManagementService, folder: Folder, roles: list[Role]) -> None:
        try:
            metadata = service.health_metadata(folder.path)
        except (ReadOnlyManagementError, ValueError, OSError):
            return
        self.values[folder.id, "Directory"] = (metadata.file_type if metadata else "absent",)
        if metadata and metadata.path != folder.path:
            self.values.pop((folder.id, "Directory"))
            return
        if not metadata or metadata.file_type != "directory":
            return
        self.values[folder.id, "Jail metadata"] = (metadata.owner, metadata.group, oct(metadata.mode))
        if service.expected_selinux_context:
            state = attempt(lambda: service.get_inventory_selinux(folder.path))
            if state and not state.enabled:
                self.values[folder.id, "SELinux context"] = ("disabled",)
            elif state and state.context:
                self.values[folder.id, "SELinux context"] = (state.context,)
        entries = attempt(lambda: service.get_inventory_acls(folder.path, compare_masks=True))
        if entries is None:
            return
        for default, prop in ((False, "Access ACL"), (True, "Default ACL")):
            key = (folder.id, prop)
            result = acl_values(entries, folder.path, roles, default)
            if result is None:
                self.partial.add(key)
            else:
                self.values[key] = result


def acl_values(entries: tuple[PosixAclEntry, ...], path: str, roles: list[Role], default: bool) -> Values | None:
    if any(entry.path != path for entry in entries):
        return None
    for scope in ((False, True) if default else (False,)):
        subset = [entry for entry in entries if entry.default == scope]
        if scope and not subset:
            return ()
        if len({(e.entry_type, e.qualifier) for e in subset}) != len(subset):
            return None
        if not {"user", "group", "other"} <= {e.entry_type for e in subset if not e.qualifier}:
            return None
    names = {role.linux_group: role.name for role in roles}
    mask = next((e.permissions for e in subset if e.entry_type == "mask"), None)
    values: list[str] = []
    for entry in subset:
        if entry.entry_type != "group" or entry.qualifier not in names:
            continue
        if not mask:
            return None
        effective = "".join(p if p == m else "-" for p, m in zip(entry.permissions, mask))
        suffix = "" if effective == entry.permissions else " (masked to " + effective + ")"
        values.append(f"{names[entry.qualifier]} {entry.permissions}{suffix}")
    return tuple(sorted(values))
