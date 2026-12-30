"""Read-only drift detection between desired DB state and Linux inventory."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sftp_access_manager.core.effective_access import strongest_grants
from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.core.models.permission_grant import Permission
from sftp_access_manager.core.policy_engine import acl_permissions_for_permission
from sftp_access_manager.core.ssh_public_keys import normalize_ssh_public_key_identity
from sftp_access_manager.database.models import Folder, PermissionGrant, Role, User
from sftp_access_manager.database.repositories import (
    FolderRepository,
    InboundAuthorizedKeyRepository,
    PermissionGrantRepository,
    RoleRepository,
    UserRepository,
)
from sftp_access_manager.linux.executor import CommandExecutionError
from sftp_access_manager.linux.inventory import (
    AuthorizedKeysInventory,
    FilesystemMetadata,
    LinuxGroupInventory,
    LinuxInventoryError,
    MissingInventoryPath,
    LinuxInventoryService,
    PosixAclEntry,
)


@dataclass(frozen=True, slots=True)
class DriftItem:
    """One detected desired-vs-actual drift item."""

    severity: str
    resource_type: str
    resource_id: str
    message: str
    desired_state: dict[str, Any]
    actual_state: dict[str, Any]
    suggested_planned_action: PlannedAction | None


@dataclass(frozen=True, slots=True)
class DriftReport:
    """Read-only drift report."""

    items: tuple[DriftItem, ...]

    @property
    def has_drift(self) -> bool:
        """Return whether drift was detected."""
        return bool(self.items)


@dataclass(frozen=True, slots=True)
class DriftRepositories:
    """Repository dependencies used by drift detection."""

    users: UserRepository
    roles: RoleRepository
    folders: FolderRepository
    permission_grants: PermissionGrantRepository
    inbound_authorized_keys: InboundAuthorizedKeyRepository | None = None


class DriftDetectionService:
    """Compare desired database state with read-only Linux inventory."""

    def __init__(
        self,
        repositories: DriftRepositories,
        inventory: LinuxInventoryService,
        *,
        authorized_keys_inventory: LinuxInventoryService | None = None,
        managed_roots: tuple[str, ...] = ("/srv/sftp",),
        expected_selinux_context: str | None = None,
    ) -> None:
        self.repositories = repositories
        self.inventory = inventory
        self.authorized_keys_inventory = authorized_keys_inventory or inventory
        self.managed_roots = managed_roots
        self.expected_selinux_context = expected_selinux_context

    def generate_report(self) -> DriftReport:
        """Generate a drift report without applying fixes."""
        desired_users = self.repositories.users.list()
        desired_roles = self.repositories.roles.list()
        desired_folders = [folder for folder in self.repositories.folders.list() if folder.enabled]
        desired_grants = strongest_grants(self.repositories.permission_grants.list())

        uids = {user.username: user.uid for user in self.inventory.users()}
        actual_users = set(uids)
        actual_groups = {group.name: group for group in self.inventory.groups()}

        items: list[DriftItem] = []
        items.extend(self._missing_users(desired_users, actual_users))
        items.extend(self._missing_groups(desired_roles, actual_groups))
        items.extend(self._incorrect_memberships(desired_users, desired_roles, actual_groups, uids))
        items.extend(self._authorized_keys_drift(desired_users, actual_users))

        sftp_root_users_by_folder_id: dict[str, list[User]] = {}
        for user in desired_users:
            if user.sftp_root_folder_id is not None:
                sftp_root_users_by_folder_id.setdefault(user.sftp_root_folder_id, []).append(user)
        managed_groups_by_name = {role.linux_group: role for role in desired_roles}
        managed_groups = managed_groups_by_name.keys()
        by_folder: dict[str, dict[str, PermissionGrant]] = {}
        for grant in desired_grants:
            by_folder.setdefault(grant.folder_id, {})[grant.role.linux_group] = grant

        existing_file_types: dict[str, str] = {}
        for folder in desired_folders:
            directory = None
            sftp_root_users = sftp_root_users_by_folder_id.get(folder.id, [])
            if sftp_root_users:
                directory = self.inventory.managed_directory(folder.path, managed_roots=self.managed_roots)
                if not directory.exists or directory.metadata is None:
                    items.extend(missing_managed_sftp_root_item(user, folder) for user in sftp_root_users)
                    continue
                filesystem = directory.metadata
                for user in sftp_root_users:
                    items.extend(managed_sftp_root_metadata_drift_items(user, folder, filesystem))
            else:
                try:
                    filesystem = self.inventory.filesystem(folder.path)
                except MissingInventoryPath:
                    items.append(missing_folder_item(folder))
                    continue
            existing_file_types[folder.id] = filesystem.file_type

            # Inspect the folder even if its final grant has been removed.
            file_type = filesystem.file_type
            if not managed_groups:
                continue
            try:
                if file_type == "symbolic link":
                    raise LinuxInventoryError("refusing to follow a symbolic link")
                if directory is None:
                    entries = self.inventory.acls(folder.path)
                elif directory.acl_error is not None:
                    raise LinuxInventoryError(directory.acl_error)
                else:
                    entries = directory.acl_entries
            except (LinuxInventoryError, CommandExecutionError) as exc:
                items.append(DriftItem(
                    severity="high", resource_type="acl_inventory", resource_id=folder.id,
                    message=f"Cannot verify ACLs on {folder.path}",
                    desired_state={"path": folder.path}, actual_state={"error": str(exc)},
                    suggested_planned_action=None,
                ))
                continue
            expected = by_folder.get(folder.id, {})
            for grant in expected.values():
                access = acl_drift_item(grant, entries)
                if access is not None:
                    items.append(access)
                if file_type == "directory":
                    default = default_acl_drift_item(grant, entries)
                    if default is not None:
                        items.append(default)
            for entry in entries:
                if (entry.entry_type == "group" and entry.qualifier in managed_groups
                        and entry.qualifier not in expected and (not entry.default or file_type == "directory")):
                    items.append(unexpected_acl_item(folder, entry, managed_groups_by_name[entry.qualifier]))

        if self.expected_selinux_context is not None:
            for folder in desired_folders:
                if folder.id not in existing_file_types:
                    continue
                selinux = self.inventory.selinux(folder.path)
                if selinux.enabled and selinux.context != self.expected_selinux_context:
                    items.append(selinux_context_item(folder, self.expected_selinux_context, selinux.context))

        return DriftReport(items=tuple(items))

    def _missing_users(self, desired_users: list[User], actual_users: set[str]) -> list[DriftItem]:
        return [
            missing_user_item(user)
            for user in sorted(desired_users, key=lambda item: item.username)
            if user.access_enabled and user.username not in actual_users
        ]

    def _missing_groups(
        self,
        desired_roles: list[Role],
        actual_groups: dict[str, LinuxGroupInventory],
    ) -> list[DriftItem]:
        return [
            missing_group_item(role, self.managed_roots[0] if role.root_id and len(self.managed_roots) == 1 else None)
            for role in sorted(desired_roles, key=lambda item: item.linux_group)
            if role.enabled and role.linux_group not in actual_groups
        ]

    def _incorrect_memberships(
        self,
        desired_users: list[User],
        desired_roles: list[Role],
        actual_groups: dict[str, LinuxGroupInventory],
        uids: dict[str, int],
    ) -> list[DriftItem]:
        items: list[DriftItem] = []
        if any(role.root_id for role in desired_roles):
            # Host inventory may contain identities managed by another customer.
            from dataclasses import replace
            visible = {user.username for user in desired_users}
            actual_groups = {
                name: replace(group, members=tuple(m for m in group.members if m in visible))
                for name, group in actual_groups.items()
            }
        # A managed group remains authoritative even after its last assignment disappears.
        roles_by_group = {role.linux_group: role for role in desired_roles}
        desired_members_by_group: dict[str, set[str]] = {group: set() for group in roles_by_group}
        for user in sorted(desired_users, key=lambda item: item.username):
            if not user.access_enabled:
                # A temporary block must not trigger permanent removal of assigned groups.
                if user.suspended or (user.enabled and user.expired):
                    for role in user.roles:
                        desired_members_by_group[role.linux_group].add(user.username)
                continue
            for role in sorted(user.roles, key=lambda item: item.linux_group):
                desired_members_by_group.setdefault(role.linux_group, set()).add(user.username)
                group = actual_groups.get(role.linux_group)
                if group is None:
                    continue
                members = group.members
                if user.username not in members:
                    root = self.managed_roots[0] if len(self.managed_roots) == 1 else ""
                    items.append(missing_membership_item(user, role, members, root, uids.get(user.username, 0), group.gid))
        for group_name, desired_members in sorted(desired_members_by_group.items()):
            group = actual_groups.get(group_name)
            if group is None:
                continue
            unexpected = set(group.members) - desired_members
            if not unexpected:
                continue
            role = roles_by_group[group_name]
            scopes = sorted({grant.folder.path for grant in role.permission_grants if grant.access_enabled})
            if not scopes and len(self.managed_roots) == 1:
                scopes = list(self.managed_roots)
            for username in sorted(unexpected):
                items.append(unexpected_membership_item(username, group.name, group.members, scopes=scopes))
        return items

    def _authorized_keys_drift(self, desired_users: list[User], actual_users: set[str]) -> list[DriftItem]:
        """Return authorized_keys drift items for enabled desired inbound keys."""
        if self.repositories.inbound_authorized_keys is None:
            return []
        items: list[DriftItem] = []
        for user in sorted(desired_users, key=lambda item: item.username):
            if not user.access_enabled or user.username not in actual_users:
                continue
            managed_keys = self.repositories.inbound_authorized_keys.list_for_user(user.id)
            if not managed_keys:
                continue
            try:
                actual = self.authorized_keys_inventory.authorized_keys(user.username, managed_roots=self.managed_roots)
            except LinuxInventoryError as exc:
                enabled_keys = [key for key in managed_keys if key.authorized]
                if enabled_keys:
                    items.append(authorized_keys_inventory_error_item(user, enabled_keys, str(exc)))
                continue
            items.extend(authorized_keys_drift_items(user, managed_keys, actual))
        return items


def missing_user_item(user: User) -> DriftItem:
    """Build missing-user drift item."""
    return DriftItem(
        severity="high",
        resource_type="user",
        resource_id=user.id,
        message=f"Linux user is missing: {user.username}",
        desired_state={"username": user.username, "enabled": user.access_enabled},
        actual_state={"exists": False},
        suggested_planned_action=PlannedAction(
            kind=ActionKind.CREATE_USER,
            description=f"Create Linux user {user.username}",
            parameters=create_user_parameters(user),
        ),
    )


def create_user_parameters(user: User) -> dict[str, str]:
    """Return structured user-creation parameters with a managed scope when available."""
    parameters = {"username": user.username}
    if user.sftp_root_folder is not None:
        parameters["resource_scope"] = user.sftp_root_folder.path
    return parameters


def missing_group_item(role: Role, root: str | None = None) -> DriftItem:
    """Build missing-group drift item."""
    return DriftItem(
        severity="high",
        resource_type="group",
        resource_id=role.id,
        message=f"Linux group is missing: {role.linux_group}",
        desired_state={"role": role.name, "group": role.linux_group},
        actual_state={"exists": False},
        suggested_planned_action=PlannedAction(
            kind=ActionKind.CREATE_GROUP,
            description=f"Create Linux group {role.linux_group}",
            parameters={"group": role.linux_group, **({"resource_scope": root, "managed_root": root,
                                                      "resource_id": role.id} if root else {})},
        ),
    )


def missing_membership_item(user: User, role: Role, actual_members: tuple[str, ...],
                            root: str | None = None, uid: int = 0, gid: int = 0) -> DriftItem:
    """Build missing-group-membership drift item."""
    from sftp_access_manager.core.membership_repair import addition_parameters
    params: dict[str, Any] = {"username": user.username, "group": role.linux_group}
    # Onboarding binds a new account before its numeric identities exist.
    scoped = root is not None and bool(user.root_id or role.root_id)
    if scoped and root is not None:
        try:
            params = addition_parameters(user, role, root, uid, gid)
        except ValueError:
            params = {}
    return DriftItem(
        severity="medium",
        resource_type="group_membership",
        resource_id=f"{user.id}:{role.id}",
        message=f"User {user.username} is not a member of {role.linux_group}",
        desired_state={"username": user.username, "group": role.linux_group},
        actual_state={"members": list(actual_members)},
        suggested_planned_action=PlannedAction(
            kind=ActionKind.ADD_USER_TO_GROUP,
            description=f"Add user {user.username} to group {role.linux_group}",
            parameters=params, requires_approval=scoped,
        ) if params else None,
    )


def unexpected_membership_item(
    username: str, group: str, actual_members: tuple[str, ...], *, scopes: list[str]
) -> DriftItem:
    """Build unexpected-group-membership drift item."""
    return DriftItem(
        severity="medium",
        resource_type="group_membership",
        resource_id=f"{username}:{group}",
        message=f"User {username} is unexpectedly a member of {group}",
        desired_state={"username": username, "group": group, "member": False},
        actual_state={"members": list(actual_members)},
        suggested_planned_action=membership_removal_action(username, group, scopes),
    )


def membership_removal_action(
    username: str, group: str, scopes: list[str], *, reason: str | None = None,
    user_id: str | None = None, role_id: str | None = None,
) -> PlannedAction:
    """Bind the departing role's review scopes before the assignment disappears."""
    parameters: dict[str, Any] = {"username": username, "group": group}
    if scopes:
        parameters.update(resource_scope=scopes[0], review_scopes=scopes, resource_id=f"{username}:{group}")
    if user_id and role_id:
        parameters.update(user_id=user_id, role_id=role_id)
    return PlannedAction(
        kind=ActionKind.REMOVE_USER_FROM_GROUP,
        description=f"Remove user {username} from group {group}" + (f". Reason: {reason}" if reason else ""),
        parameters=parameters,
        destructive=True,
        requires_approval=True,
    )


def missing_folder_item(folder: Folder) -> DriftItem:
    """Build missing-folder drift item."""
    return DriftItem(
        severity="high",
        resource_type="folder",
        resource_id=folder.id,
        message=f"Managed folder is missing: {folder.path}",
        desired_state={"path": folder.path, "owner": folder.owner, "group": folder.group, "mode": folder.mode},
        actual_state={"exists": False},
        suggested_planned_action=PlannedAction(
            kind=ActionKind.ENSURE_DIRECTORY,
            description=f"Ensure managed directory {folder.path}",
            parameters={"path": folder.path},
        ),
    )


def missing_managed_sftp_root_item(user: User, folder: Folder) -> DriftItem:
    """Build a missing managed-user SFTP root drift item."""
    return DriftItem(
        severity="high",
        resource_type="managed_sftp_root",
        resource_id=user.id,
        message=f"Managed SFTP root is missing for {user.username}: {folder.path}",
        desired_state=managed_sftp_root_desired_state(user, folder),
        actual_state={"exists": False},
        suggested_planned_action=PlannedAction(
            kind=ActionKind.ENSURE_DIRECTORY,
            description=f"Ensure managed SFTP root directory {folder.path}",
            parameters={"path": folder.path, "mode": folder.mode},
        ),
    )


def managed_sftp_root_metadata_drift_items(
    user: User,
    folder: Folder,
    actual: FilesystemMetadata,
) -> list[DriftItem]:
    """Return non-destructive metadata findings for one managed-user SFTP root."""
    items: list[DriftItem] = []
    desired_state = managed_sftp_root_desired_state(user, folder)
    if actual.file_type != "directory":
        items.append(
            DriftItem(
                severity="high",
                resource_type="managed_sftp_root",
                resource_id=user.id,
                message=f"Managed SFTP root is not a directory for {user.username}: {folder.path}",
                desired_state=desired_state,
                actual_state={"exists": True, "file_type": actual.file_type},
                suggested_planned_action=None,
            )
        )
        return items
    if actual.owner != folder.owner or actual.group != folder.group:
        items.append(
            DriftItem(
                severity="high",
                resource_type="managed_sftp_root_ownership",
                resource_id=user.id,
                message=f"Managed SFTP root ownership is incorrect for {user.username}: {folder.path}",
                desired_state={"path": folder.path, "owner": folder.owner, "group": folder.group},
                actual_state={"owner": actual.owner, "group": actual.group},
                suggested_planned_action=None,
            )
        )
    if actual.mode != folder.mode:
        items.append(
            DriftItem(
                severity="high",
                resource_type="managed_sftp_root_mode",
                resource_id=user.id,
                message=f"Managed SFTP root mode is incorrect for {user.username}: {folder.path}",
                desired_state={"path": folder.path, "mode": folder.mode},
                actual_state={"mode": actual.mode},
                suggested_planned_action=None,
            )
        )
    return items


def managed_sftp_root_desired_state(user: User, folder: Folder) -> dict[str, Any]:
    """Return expected managed-root directory metadata."""
    return {
        "username": user.username,
        "path": folder.path,
        "owner": folder.owner,
        "group": folder.group,
        "mode": folder.mode,
    }


def unexpected_acl_item(folder: Folder, entry: PosixAclEntry, role: Role) -> DriftItem:
    """A managed group may have been granted access outside the application."""
    kind = "default_acl" if entry.default else "acl"
    label = "default ACL" if entry.default else "access ACL"
    return DriftItem(
        severity="high",
        resource_type=kind,
        resource_id=f"{folder.id}:{entry.qualifier}:{kind}",
        message=f"Unexpected {label} for group {entry.qualifier} on {folder.path} without a permission grant",
        desired_state={"path": folder.path, "group": entry.qualifier, "default": entry.default, "present": False},
        actual_state={"permissions": entry.permissions, "group": entry.qualifier, "default": entry.default},
        suggested_planned_action=PlannedAction(
            kind=ActionKind.REMOVE_DEFAULT_ACL if entry.default else ActionKind.REMOVE_ACL,
            description=f"Remove {label} for {role.linux_group} ({entry.permissions}) on {folder.path}",
            parameters={
                "path": folder.path, "group": role.linux_group, "role_id": role.id,
                "folder_id": folder.id, "expected_permissions": entry.permissions,
            },
            destructive=True,
            requires_approval=True,
        ),
    )


@dataclass(frozen=True, slots=True)
class ProjectedGrant:
    id: str
    role: Role
    folder: Folder
    permission: Permission


def acl_drift_item(grant: PermissionGrant | ProjectedGrant, actual_entries: tuple[PosixAclEntry, ...]) -> DriftItem | None:
    """Return ACL drift item when the expected role-group ACL is missing or wrong."""
    desired_permissions = acl_permissions_for_permission(Permission(grant.permission.value))
    desired_group = grant.role.linux_group
    for entry in actual_entries:
        if entry.default:
            continue
        if entry.entry_type == "group" and entry.qualifier == desired_group:
            if entry.permissions == desired_permissions:
                return None
            return missing_acl_item(
                grant,
                actual={"permissions": entry.permissions, "group": desired_group},
                message=f"ACL permissions for {desired_group} on {grant.folder.path} are incorrect",
            )
    return missing_acl_item(grant, actual={"exists": False})


def default_acl_drift_item(grant: PermissionGrant | ProjectedGrant, actual_entries: tuple[PosixAclEntry, ...]) -> DriftItem | None:
    """Return default ACL drift item when the expected role-group default ACL is missing or wrong."""
    desired_permissions = acl_permissions_for_permission(Permission(grant.permission.value))
    desired_group = grant.role.linux_group
    for entry in actual_entries:
        if not entry.default:
            continue
        if entry.entry_type == "group" and entry.qualifier == desired_group:
            if entry.permissions == desired_permissions:
                return None
            return missing_default_acl_item(
                grant,
                actual={"permissions": entry.permissions, "group": desired_group},
                message=f"Default ACL permissions for {desired_group} on {grant.folder.path} are incorrect",
            )
    return missing_default_acl_item(grant, actual={"exists": False})


def missing_acl_item(
    grant: PermissionGrant | ProjectedGrant,
    *,
    actual: dict[str, Any],
    message: str | None = None,
) -> DriftItem:
    """Build missing or mismatched ACL drift item."""
    permissions = acl_permissions_for_permission(Permission(grant.permission.value))
    group = grant.role.linux_group
    return DriftItem(
        severity="high",
        resource_type="acl",
        resource_id=grant.id,
        message=message or f"ACL is missing for group {group} on {grant.folder.path}",
        desired_state={"path": grant.folder.path, "group": group, "permissions": permissions},
        actual_state=actual,
        suggested_planned_action=PlannedAction(
            kind=ActionKind.SET_ACL,
            description=f"Set ACL group:{group}:{permissions} on {grant.folder.path}",
            parameters={
                "path": grant.folder.path,
                "target_type": "group",
                "target": group,
                "permissions": permissions,
                "acl_entry": f"group:{group}:{permissions}",
            },
        ),
    )


def missing_default_acl_item(
    grant: PermissionGrant | ProjectedGrant,
    *,
    actual: dict[str, Any],
    message: str | None = None,
) -> DriftItem:
    """Build missing or mismatched default ACL drift item."""
    permissions = acl_permissions_for_permission(Permission(grant.permission.value))
    group = grant.role.linux_group
    return DriftItem(
        severity="high",
        resource_type="default_acl",
        resource_id=grant.id,
        message=message or f"Default ACL is missing for group {group} on {grant.folder.path}",
        desired_state={"path": grant.folder.path, "group": group, "permissions": permissions, "default": True},
        actual_state=actual,
        suggested_planned_action=PlannedAction(
            kind=ActionKind.SET_DEFAULT_ACL,
            description=f"Set default ACL default:group:{group}:{permissions} on {grant.folder.path}",
            parameters={
                "path": grant.folder.path,
                "target_type": "group",
                "target": group,
                "permissions": permissions,
                "acl_entry": f"default:group:{group}:{permissions}",
            },
        ),
    )


def authorized_keys_drift_items(
    user: User,
    managed_keys: list[Any],
    actual: AuthorizedKeysInventory,
) -> list[DriftItem]:
    """Build authorized_keys drift items from desired and actual public keys."""
    items: list[DriftItem] = []
    desired_keys = [key for key in managed_keys if key.authorized]
    disabled_keys_by_public_key = {
        normalize_ssh_public_key_identity(key.public_key): key for key in managed_keys if not key.authorized
    }
    desired_public_keys = {normalize_ssh_public_key_identity(key.public_key): key for key in desired_keys}
    actual_public_keys = {normalize_ssh_public_key_identity(key.public_key): key for key in actual.keys}
    if not actual.file_exists:
        if desired_keys:
            items.append(
                authorized_keys_item(
                    user,
                    desired_keys,
                    message=f"authorized_keys file is missing for {user.username}",
                    actual={
                        "path": actual.path,
                        "file_exists": False,
                        "readable": False,
                    },
                )
            )
        return items
    if not actual.readable:
        if desired_keys:
            items.append(
                authorized_keys_item(
                    user,
                    desired_keys,
                    message=f"authorized_keys file is not readable for {user.username}",
                    actual={
                        "path": actual.path,
                        "file_exists": actual.file_exists,
                        "readable": False,
                    },
                )
            )
        return items
    if actual.parse_errors:
        if desired_keys:
            items.append(
                authorized_keys_item(
                    user,
                    desired_keys,
                    message=f"authorized_keys contains malformed lines for {user.username}",
                    actual={
                        "path": actual.path,
                        "parse_errors": [
                            {"line_number": error.line_number, "line": error.line, "message": error.message}
                            for error in actual.parse_errors
                        ],
                    },
                )
            )
    missing_keys = sorted(set(desired_public_keys) - set(actual_public_keys))
    if missing_keys:
        items.append(
            authorized_keys_item(
                user,
                desired_keys,
                message=f"authorized_keys is missing desired keys for {user.username}",
                actual={
                    "path": actual.path,
                    "missing_public_keys": missing_keys,
                },
            )
        )
    extra_keys = sorted(set(actual_public_keys) - set(desired_public_keys))
    removable_keys = [public_key for public_key in extra_keys if public_key in disabled_keys_by_public_key]
    for public_key in removable_keys:
        key = disabled_keys_by_public_key[public_key]
        items.append(authorized_keys_removal_item(user, key, actual.path))
    unmanaged_keys = [public_key for public_key in extra_keys if public_key not in disabled_keys_by_public_key]
    if unmanaged_keys:
        items.append(
            DriftItem(
                severity="medium",
                resource_type="authorized_keys",
                resource_id=user.id,
                message=f"authorized_keys contains unmanaged keys for {user.username}",
                desired_state=authorized_keys_desired_state(user, desired_keys),
                actual_state={"path": actual.path, "extra_public_keys": unmanaged_keys},
                suggested_planned_action=None,
            )
        )
    return items


def authorized_keys_inventory_error_item(user: User, desired_keys: list[Any], error: str) -> DriftItem:
    """Build authorized_keys drift item for inventory errors."""
    return authorized_keys_item(
        user,
        desired_keys,
        message=f"authorized_keys inventory failed for {user.username}",
        actual={"error": error},
    )


def authorized_keys_item(
    user: User,
    desired_keys: list[Any],
    *,
    message: str,
    actual: dict[str, Any],
) -> DriftItem:
    """Build an authorized_keys drift item with sync suggestion."""
    return DriftItem(
        severity="high",
        resource_type="authorized_keys",
        resource_id=user.id,
        message=message,
        desired_state=authorized_keys_desired_state(user, desired_keys),
        actual_state=actual,
        suggested_planned_action=authorized_keys_sync_action(user, desired_keys),
    )


def authorized_keys_desired_state(user: User, desired_keys: list[Any]) -> dict[str, Any]:
    """Return desired authorized_keys state without private key material."""
    return {
        "target_user": user.username,
        "target_path": f"managed-account://{user.username}/authorized_keys",
        "desired_keys": [
            {
                "public_key": normalize_ssh_public_key_identity(key.public_key),
                "fingerprint": key.fingerprint,
                "label": key.label,
            }
            for key in sorted(desired_keys, key=lambda item: normalize_ssh_public_key_identity(item.public_key))
            if key.authorized
        ],
    }


def authorized_keys_sync_action(user: User, desired_keys: list[Any]) -> PlannedAction:
    """Return structured authorized_keys sync action without shell command semantics."""
    desired_state = authorized_keys_desired_state(user, desired_keys)
    parameters: dict[str, Any] = {
        "resource_type": "authorized_keys",
        "action": "sync_authorized_keys",
        "target_user": desired_state["target_user"],
        "target_path": desired_state["target_path"],
        "desired_keys": desired_state["desired_keys"],
    }
    if user.sftp_root_folder is not None:
        parameters["resource_scope"] = user.sftp_root_folder.path
    return PlannedAction(
        kind=ActionKind.SYNC_AUTHORIZED_KEYS,
        description=f"Sync authorized_keys for {user.username}",
        parameters=parameters,
    )


def authorized_keys_removal_item(user: User, key: Any, path: str) -> DriftItem:
    """Build managed authorized-key removal drift for disabled metadata."""
    public_key = normalize_ssh_public_key_identity(key.public_key)
    return DriftItem(
        severity="medium",
        resource_type="authorized_keys",
        resource_id=user.id,
        message=f"authorized_keys contains disabled managed key for {user.username}",
        desired_state={
            "target_user": user.username,
            "target_path": f"managed-account://{user.username}/authorized_keys",
            "public_key": public_key,
            "enabled": False,
            "fingerprint": key.fingerprint,
            "label": key.label,
        },
        actual_state={"path": path, "public_key": public_key},
        suggested_planned_action=authorized_key_remove_action(user, key),
    )


def authorized_key_remove_action(user: User, key: Any) -> PlannedAction:
    """Return structured authorized_keys remove action for disabled managed metadata."""
    public_key = normalize_ssh_public_key_identity(key.public_key)
    parameters: dict[str, Any] = {
        "resource_type": "authorized_keys",
        "action": "remove_authorized_key",
        "target_user": user.username,
        "target_path": f"managed-account://{user.username}/authorized_keys",
        "public_key": public_key,
        "fingerprint": key.fingerprint,
        "label": key.label,
    }
    if user.sftp_root_folder is not None:
        parameters["resource_scope"] = user.sftp_root_folder.path
    return PlannedAction(
        kind=ActionKind.REMOVE_AUTHORIZED_KEY,
        description=f"Remove disabled authorized_key for {user.username}",
        parameters=parameters,
        destructive=True,
        requires_approval=True,
    )


def selinux_context_item(folder: Folder, desired_context: str, actual_context: str | None) -> DriftItem:
    """Build SELinux context mismatch drift item."""
    return DriftItem(
        severity="medium",
        resource_type="selinux_context",
        resource_id=folder.id,
        message=f"SELinux context for {folder.path} does not match desired policy",
        desired_state={"path": folder.path, "context": desired_context},
        actual_state={"context": actual_context},
        suggested_planned_action=PlannedAction(
            kind=ActionKind.SET_SELINUX_CONTEXT,
            description=f"Set SELinux context {desired_context} on {folder.path}",
            parameters={"path": folder.path, "context": desired_context},
        ),
    )
