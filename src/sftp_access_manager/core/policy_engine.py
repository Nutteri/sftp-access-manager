"""Convert desired access policy into planned Linux operations."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath

from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.core.models.permission_grant import Permission
from sftp_access_manager.core.validators import (
    validate_linux_group_name,
    validate_linux_username,
    validate_managed_folder_path,
    validate_permission,
    validate_role_name,
)

DEFAULT_LINUX_GROUP_PREFIX = "sftp_"
DEFAULT_MANAGED_ROOT = "/srv/sftp"


@dataclass(frozen=True, slots=True)
class UserRoleFolderGrant:
    """Desired policy input for granting a user role access to a folder."""

    username: str
    role_name: str
    folder_path: str | PurePosixPath
    permission: Permission | str
    linux_group: str | None = None


def plan_user_role_folder_grant(
    grant: UserRoleFolderGrant,
    *,
    managed_root: str | PurePosixPath = DEFAULT_MANAGED_ROOT,
    linux_group_prefix: str = DEFAULT_LINUX_GROUP_PREFIX,
    dry_run: bool = True,
) -> ActionPlan:
    """Plan actions for granting a user role-based folder access.

    First supported scenario:
    grant a user a role, then grant that role permission on a managed folder.
    """
    username = validate_linux_username(grant.username)
    role_name = validate_role_name(grant.role_name)
    permission = validate_permission(grant.permission)
    folder_path = validate_managed_folder_path(grant.folder_path, managed_root=managed_root)
    linux_group = (
        validate_linux_group_name(grant.linux_group) if grant.linux_group is not None
        else linux_group_name_for_role(role_name, prefix=linux_group_prefix)
    )
    acl_permissions = acl_permissions_for_permission(permission)
    acl_entry = f"group:{linux_group}:{acl_permissions}"

    return ActionPlan(
        dry_run=dry_run,
        actions=(
            PlannedAction(
                kind=ActionKind.CREATE_GROUP,
                description=f"Create Linux group {linux_group}",
                parameters={"group": linux_group},
            ),
            PlannedAction(
                kind=ActionKind.CREATE_USER,
                description=f"Create Linux user {username}",
                parameters={"username": username},
            ),
            PlannedAction(
                kind=ActionKind.ADD_USER_TO_GROUP,
                description=f"Add user {username} to group {linux_group}",
                parameters={"username": username, "group": linux_group},
            ),
            PlannedAction(
                kind=ActionKind.ENSURE_DIRECTORY,
                description=f"Ensure managed directory {folder_path}",
                parameters={"path": str(folder_path)},
            ),
            PlannedAction(
                kind=ActionKind.SET_ACL,
                description=f"Set ACL {acl_entry} on {folder_path}",
                parameters={
                    "path": str(folder_path),
                    "target_type": "group",
                    "target": linux_group,
                    "permissions": acl_permissions,
                    "acl_entry": acl_entry,
                },
            ),
        ),
    )


def linux_group_name_for_role(
    role_name: str,
    *,
    prefix: str = DEFAULT_LINUX_GROUP_PREFIX,
) -> str:
    """Return the Linux group name that represents a role."""
    validated_role_name = validate_role_name(role_name)
    validate_linux_group_name(prefix.rstrip("_"))
    return validate_linux_group_name(f"{prefix}{validated_role_name}")


def acl_permissions_for_permission(permission: Permission | str) -> str:
    """Translate application permission into directory ACL permissions."""
    validated_permission = validate_permission(permission)
    if validated_permission is Permission.READ:
        return "r-x"
    if validated_permission is Permission.WRITE:
        return "rwx"
    if validated_permission is Permission.MANAGE:
        return "rwx"
    raise AssertionError(f"unhandled permission: {validated_permission}")
