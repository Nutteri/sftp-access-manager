"""Effective-access calculation and explanation from desired policy state."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from sftp_access_manager.database.models import Folder, PermissionGrant, Role, User
from sftp_access_manager.database.repositories import (
    FolderRepository,
    PermissionGrantRepository,
    RoleRepository,
    UserRepository,
)

PERMISSION_RANK = {
    "read": 1,
    "write": 2,
    "manage": 2,
}


@dataclass(frozen=True, slots=True)
class FolderAccess:
    """A folder a user can access."""

    folder_id: str
    path: str
    permission: str
    roles: tuple[str, ...]
    explanations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class UserAccess:
    """A user that can access a folder."""

    user_id: str
    username: str
    permission: str
    roles: tuple[str, ...]
    explanations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AccessExplanation:
    """Explanation for whether a user can access a folder."""

    user_id: str
    username: str
    folder_id: str
    path: str
    has_access: bool
    permission: str | None
    roles: tuple[str, ...] = field(default_factory=tuple)
    explanations: tuple[str, ...] = field(default_factory=tuple)
    message: str | None = None


@dataclass(frozen=True, slots=True)
class EffectiveAccessRepositories:
    """Repository dependencies for effective-access calculation."""

    users: UserRepository
    roles: RoleRepository
    folders: FolderRepository
    permission_grants: PermissionGrantRepository


class EffectiveAccessService:
    """Explain effective access from database desired state only."""

    def __init__(self, repositories: EffectiveAccessRepositories) -> None:
        self.repositories = repositories

    def folders_for_user(self, user_id: str, *, exclude_role_id: str | None = None) -> list[FolderAccess]:
        """Return folders an enabled user can access through assigned roles."""
        user = self.repositories.users.get(user_id)
        if user is None or not user.access_enabled:
            return []

        access_by_folder: dict[str, list[tuple[Folder, Role, PermissionGrant]]] = {}
        for role in sorted(user.roles, key=lambda item: item.name):
            if role.id == exclude_role_id:
                continue
            for grant in self.repositories.permission_grants.list_for_role(role.id):
                access_by_folder.setdefault(grant.folder_id, []).append((grant.folder, role, grant))

        return [
            folder_access_from_matches(user, folder_id, matches)
            for folder_id, matches in sorted(
                access_by_folder.items(),
                key=lambda item: sorted(match[0].path for match in item[1])[0],
            )
        ]

    def users_for_folder(self, folder_id: str) -> list[UserAccess]:
        """Return users that can access a folder through assigned roles."""
        folder = self.repositories.folders.get(folder_id)
        if folder is None:
            return []

        users_by_id = {user.id: user for user in self.repositories.users.list() if user.access_enabled}
        matches_by_user: dict[str, list[tuple[User, Role, PermissionGrant]]] = {}
        for grant in self.repositories.permission_grants.list_for_folder(folder.id):
            role = grant.role
            for user in role.users:
                if user.id in users_by_id:
                    matches_by_user.setdefault(user.id, []).append((user, role, grant))

        return [
            user_access_from_matches(folder, user_id, matches)
            for user_id, matches in sorted(
                matches_by_user.items(),
                key=lambda item: sorted(match[0].username for match in item[1])[0],
            )
        ]

    def explain_user_folder(self, user_id: str, folder_id: str) -> AccessExplanation | None:
        """Explain why a user does or does not have access to a folder."""
        user = self.repositories.users.get(user_id)
        folder = self.repositories.folders.get(folder_id)
        if user is None or folder is None:
            return None
        if not user.access_enabled:
            return AccessExplanation(
                user_id=user.id,
                username=user.username,
                folder_id=folder.id,
                path=folder.path,
                has_access=False,
                permission=None,
                message=f"{user.username} is disabled",
            )

        matches = [
            (role, grant)
            for role in sorted(user.roles, key=lambda item: item.name)
            for grant in self.repositories.permission_grants.list_for_role(role.id)
            if grant.folder_id == folder.id
        ]
        if not matches:
            return AccessExplanation(
                user_id=user.id,
                username=user.username,
                folder_id=folder.id,
                path=folder.path,
                has_access=False,
                permission=None,
                message=f"{user.username} has no role grant on {folder.path}",
            )

        permission = highest_permission(grant.permission.value for _, grant in matches)
        roles = tuple(role.name for role, _ in matches)
        source = next(role.name for role, grant in matches if canonical_permission(grant.permission.value) == permission)
        explanations = tuple(
            explanation_for(user=user, role=role, folder=folder, grant=grant) for role, grant in matches
        )
        return AccessExplanation(
            user_id=user.id,
            username=user.username,
            folder_id=folder.id,
            path=folder.path,
            has_access=True,
            permission=permission,
            roles=roles,
            explanations=explanations,
            message=(
                f"{user.username} has {permission} access to {folder.path} because "
                f"{user.username} has role {source} and role {source} has "
                f"{permission} grant on that folder"
            ),
        )


def folder_access_from_matches(
    user: User,
    folder_id: str,
    matches: list[tuple[Folder, Role, PermissionGrant]],
) -> FolderAccess:
    """Build folder access from role/grant matches."""
    folder = matches[0][0]
    permission = highest_permission(match[2].permission.value for match in matches)
    roles = tuple(match[1].name for match in sorted(matches, key=lambda item: item[1].name))
    explanations = tuple(
        explanation_for(user=user, role=role, folder=folder, grant=grant)
        for folder, role, grant in sorted(matches, key=lambda item: (item[1].name, item[2].permission.value))
    )
    return FolderAccess(
        folder_id=folder_id,
        path=folder.path,
        permission=permission,
        roles=roles,
        explanations=explanations,
    )


def user_access_from_matches(
    folder: Folder,
    user_id: str,
    matches: list[tuple[User, Role, PermissionGrant]],
) -> UserAccess:
    """Build user access from role/grant matches."""
    user = matches[0][0]
    permission = highest_permission(match[2].permission.value for match in matches)
    roles = tuple(match[1].name for match in sorted(matches, key=lambda item: item[1].name))
    explanations = tuple(
        explanation_for(user=user, role=role, folder=folder, grant=grant)
        for user, role, grant in sorted(matches, key=lambda item: (item[1].name, item[2].permission.value))
    )
    return UserAccess(
        user_id=user_id,
        username=user.username,
        permission=permission,
        roles=roles,
        explanations=explanations,
    )


def strongest_grants(grants: Iterable[PermissionGrant]) -> list[PermissionGrant]:
    """Resolve each role-folder pair once using the same ordering as effective access."""
    selected: dict[tuple[str, str], PermissionGrant] = {}
    for grant in grants:
        if not grant.access_enabled:
            continue
        key = (grant.role_id, grant.folder_id)
        current = selected.get(key)
        if current is None or PERMISSION_RANK[grant.permission.value] > PERMISSION_RANK[current.permission.value]:
            selected[key] = grant
    return list(selected.values())


def canonical_permission(permission: str) -> str:
    """Historical manage grants have exactly the directory rights of write."""
    return "write" if permission == "manage" else permission


def highest_permission(permissions: Iterable[str]) -> str:
    """Return the strongest permission from an iterable of permission strings."""
    return max(map(canonical_permission, permissions), key=PERMISSION_RANK.__getitem__)


def explanation_for(*, user: User, role: Role, folder: Folder, grant: PermissionGrant) -> str:
    """Build a role-based access explanation."""
    permission = canonical_permission(grant.permission.value)
    return (
        f"{user.username} has {permission} access to {folder.path} because "
        f"{user.username} has role {role.name} and role {role.name} has "
        f"{permission} grant on that folder"
    )
