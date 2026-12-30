"""Policy service that plans desired database state."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath

from sftp_access_manager.core.effective_access import strongest_grants
from sftp_access_manager.core.models import (
    ActionKind,
    ActionPlan,
    Folder as DomainFolder,
    PermissionGrant as DomainPermissionGrant,
    PlannedAction,
    Role as DomainRole,
    User as DomainUser,
)
from sftp_access_manager.core.models.permission_grant import Permission
from sftp_access_manager.core.policy_engine import (
    DEFAULT_LINUX_GROUP_PREFIX,
    DEFAULT_MANAGED_ROOT,
    UserRoleFolderGrant,
    plan_user_role_folder_grant,
)
from sftp_access_manager.core.ssh_public_keys import normalize_ssh_public_key_identity
from sftp_access_manager.database.models import (
    Folder as DbFolder,
    PermissionGrant as DbPermissionGrant,
    Role as DbRole,
    User as DbUser,
)
from sftp_access_manager.database.repositories import (
    FolderRepository,
    InboundAuthorizedKeyRepository,
    PermissionGrantRepository,
    RoleRepository,
    UserRepository,
)


@dataclass(frozen=True, slots=True)
class PolicyRepositories:
    """Repository dependencies used by the policy service."""

    users: UserRepository
    roles: RoleRepository
    folders: FolderRepository
    permission_grants: PermissionGrantRepository
    inbound_authorized_keys: InboundAuthorizedKeyRepository | None = None


class PolicyService:
    """Load desired state and generate deterministic dry-run action plans."""

    def __init__(
        self,
        repositories: PolicyRepositories,
        *,
        managed_root: str | PurePosixPath = DEFAULT_MANAGED_ROOT,
        linux_group_prefix: str = DEFAULT_LINUX_GROUP_PREFIX,
    ) -> None:
        self.repositories = repositories
        self.managed_root = managed_root
        self.linux_group_prefix = linux_group_prefix

    def plan_all_access(self) -> ActionPlan:
        """Plan access for every enabled user, assigned role, and role grant."""
        users = [to_domain_user(user) for user in self.repositories.users.list() if user.access_enabled]
        roles = {role.id: to_domain_role(role) for role in self.repositories.roles.list()}
        folders = {folder.id: to_domain_folder(folder) for folder in self.repositories.folders.list()}
        grants = [
            to_domain_permission_grant(grant)
            for grant in strongest_grants(self.repositories.permission_grants.list())
        ]

        actions = []
        planned_acls: set[tuple[str, str]] = set()
        for user in sorted(users, key=lambda item: item.username):
            for role_id in sorted(user.role_ids):
                role = roles.get(role_id)
                if role is None:
                    continue
                role_grants = sorted(
                    (grant for grant in grants if grant.role_id == role.id),
                    key=lambda grant: (folders[grant.folder_id].path.as_posix(), grant.permission.value),
                )
                for grant in role_grants:
                    folder = folders[grant.folder_id]
                    plan = plan_user_role_folder_grant(
                        UserRoleFolderGrant(
                            username=user.username,
                            role_name=role.name,
                            linux_group=role.linux_group,
                            folder_path=folder.path,
                            permission=grant.permission,
                        ),
                        managed_root=self.managed_root,
                        linux_group_prefix=self.linux_group_prefix,
                        dry_run=True,
                    )
                    # ACLs belong to groups, even when several users share the same role.
                    pair = (role.id, folder.id)
                    for action in plan.actions:
                        if action.kind is ActionKind.SET_ACL:
                            if pair in planned_acls:
                                continue
                            planned_acls.add(pair)
                        actions.append(action)
            actions.extend(
                self._authorized_keys_actions(
                    user_id=user.id,
                    username=user.username,
                    resource_scope=user.sftp_root_path,
                )
            )

        return ActionPlan(actions=tuple(actions), dry_run=True)

    def plan_user_access(self, user_id: str) -> ActionPlan:
        """Plan access for a single enabled user."""
        user = self.repositories.users.get(user_id)
        if user is None or not user.access_enabled:
            return ActionPlan(dry_run=True)

        domain_user = to_domain_user(user)
        roles = {role.id: to_domain_role(role) for role in user.roles}
        folders = {folder.id: to_domain_folder(folder) for folder in self.repositories.folders.list()}
        grants = [
            to_domain_permission_grant(grant)
            for grant in strongest_grants(self.repositories.permission_grants.list())
        ]

        actions = []
        for role_id in sorted(domain_user.role_ids):
            role = roles.get(role_id)
            if role is None:
                continue
            role_grants = sorted(
                (grant for grant in grants if grant.role_id == role.id),
                key=lambda grant: (folders[grant.folder_id].path.as_posix(), grant.permission.value),
            )
            for grant in role_grants:
                folder = folders[grant.folder_id]
                plan = plan_user_role_folder_grant(
                    UserRoleFolderGrant(
                        username=domain_user.username,
                        role_name=role.name,
                        linux_group=role.linux_group,
                        folder_path=folder.path,
                        permission=grant.permission,
                    ),
                    managed_root=self.managed_root,
                    linux_group_prefix=self.linux_group_prefix,
                    dry_run=True,
                )
                actions.extend(plan.actions)
        actions.extend(
            self._authorized_keys_actions(
                user_id=domain_user.id,
                username=domain_user.username,
                resource_scope=domain_user.sftp_root_path,
            )
        )

        return ActionPlan(actions=tuple(actions), dry_run=True)

    def plan_authorized_keys(self) -> ActionPlan:
        """Plan authorized_keys synchronization for all enabled users with inbound keys."""
        actions = []
        for user in sorted((user for user in self.repositories.users.list() if user.access_enabled), key=lambda item: item.username):
            actions.extend(
                self._authorized_keys_actions(
                    user_id=user.id,
                    username=user.username,
                    resource_scope=None if user.sftp_root_folder is None else user.sftp_root_folder.path,
                )
            )
        return ActionPlan(actions=tuple(actions), dry_run=True)

    def _authorized_keys_actions(
        self,
        *,
        user_id: str,
        username: str,
        resource_scope: str | None,
    ) -> tuple[PlannedAction, ...]:
        """Return planned authorized_keys sync action for enabled inbound keys."""
        if self.repositories.inbound_authorized_keys is None:
            return ()
        keys_by_public_key: dict[str, dict[str, str | None]] = {}
        for key in self.repositories.inbound_authorized_keys.list_for_user(user_id):
            if not key.authorized:
                continue
            public_key = normalize_ssh_public_key_identity(key.public_key)
            keys_by_public_key.setdefault(
                public_key,
                {
                    "public_key": public_key,
                    "fingerprint": key.fingerprint,
                    "label": key.label,
                },
            )
        desired_keys = tuple(keys_by_public_key[public_key] for public_key in sorted(keys_by_public_key))
        if not desired_keys:
            return ()
        target_path = f"managed-account://{username}/authorized_keys"
        parameters: dict[str, object] = {
            "resource_type": "authorized_keys",
            "action": "sync_authorized_keys",
            "target_user": username,
            "target_path": target_path,
            "desired_keys": list(desired_keys),
        }
        if resource_scope is not None:
            parameters["resource_scope"] = resource_scope
        return (
            PlannedAction(
                kind=ActionKind.SYNC_AUTHORIZED_KEYS,
                description=f"Sync authorized_keys for {username}",
                parameters=parameters,
            ),
        )


def to_domain_user(user: DbUser) -> DomainUser:
    """Convert a database user into a core domain user."""
    return DomainUser(
        id=user.id,
        username=user.username,
        enabled=user.access_enabled,
        sftp_root_folder_id=user.sftp_root_folder_id,
        sftp_root_path=None if user.sftp_root_folder is None else user.sftp_root_folder.path,
        role_ids=tuple(sorted(role.id for role in user.roles)),
    )


def to_domain_role(role: DbRole) -> DomainRole:
    """Convert a database role into a core domain role."""
    return DomainRole(
        id=role.id,
        name=role.name,
        linux_group=role.linux_group,
        description=role.description,
        user_ids=tuple(sorted(user.id for user in role.users)),
    )


def to_domain_folder(folder: DbFolder) -> DomainFolder:
    """Convert a database folder into a core domain folder."""
    return DomainFolder(
        id=folder.id,
        path=PurePosixPath(folder.path),
        owner=folder.owner,
        group=folder.group,
        mode=folder.mode,
        description=folder.description,
    )


def to_domain_permission_grant(grant: DbPermissionGrant) -> DomainPermissionGrant:
    """Convert a database permission grant into a core domain grant."""
    return DomainPermissionGrant(
        id=grant.id,
        role_id=grant.role_id,
        folder_id=grant.folder_id,
        permission=Permission(grant.permission.value),
        recursive=grant.recursive,
    )
