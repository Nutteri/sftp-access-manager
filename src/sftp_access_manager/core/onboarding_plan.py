"""Build a bounded, ordered action list. Never import unrelated drift into an access request."""
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath

from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.drift import (
    DriftItem, acl_drift_item, default_acl_drift_item, missing_acl_item, missing_default_acl_item,
    missing_group_item, missing_membership_item,
)
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.database.models import Folder, PermissionGrant, User


def suggested(item: DriftItem) -> PlannedAction:
    if item.suggested_planned_action is None:
        raise ValueError("Missing provisioning operation")
    return item.suggested_planned_action


@dataclass
class OnboardingPlan:
    root: str
    inventory: ReadOnlyManagementService
    account: list[PlannedAction] = field(default_factory=list)
    groups: list[PlannedAction] = field(default_factory=list)
    directories: list[PlannedAction] = field(default_factory=list)
    permissions: list[PlannedAction] = field(default_factory=list)
    memberships: list[PlannedAction] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.users = {u.username: u for u in self.inventory.get_inventory_users()}
        self.host_groups = {g.name: g for g in self.inventory.get_inventory_groups()}
        if not self.users or not self.host_groups:
            raise ValueError("Host inventory is unavailable")

    def target(self, user: User, new: bool) -> None:
        if (user.username in self.users) == new:
            raise ValueError("Account inventory conflicts with the reviewed request")
        if not new:
            record = self.users[user.username]
            jail = self.host_groups.get(HostRoot(self.root).group)
            if (not jail or record.gid != jail.gid or record.home != "/" or record.shell != "/sbin/nologin"
                    or not 1000 <= record.uid < 65534):
                raise ValueError("Existing account is outside the managed chroot")
        expected = {role.linux_group for role in user.roles}
        observed = {g.name for g in self.host_groups.values()
                    if g.name.startswith("sftp_") and user.username in g.members}
        if observed != expected:
            raise ValueError("Reconcile managed account memberships first")
        if new:
            self.account.append(PlannedAction(ActionKind.CREATE_USER, "Create SFTP account " + user.username,
                {"username": user.username, "resource_scope": self.root, "managed_root": self.root}))

    def folder(self, folder: Folder, new: bool) -> None:
        if self.inventory.directory_present(folder.path) == new:
            raise ValueError("Folder inventory conflicts with the reviewed request")
        if new:
            if not self.inventory.directory_present(str(PurePosixPath(folder.path).parent)):
                raise ValueError("Prepare the provisioning parent first")
            self.directories.append(PlannedAction(ActionKind.CREATE_DIRECTORY, "Create " + folder.path,
                                                  {"path": folder.path, "mode": folder.mode}))

    def grant(self, grant: PermissionGrant, user: User, new: bool, inherited: bool = False) -> None:
        role = grant.role
        group = self.host_groups.get(role.linux_group)
        if new:
            if group:
                raise ValueError("Proposed Linux group is already in use")
            self.groups.append(suggested(missing_group_item(role, self.root)))
            self.permissions.extend([
                suggested(missing_acl_item(grant, actual={"exists": False})),
                suggested(missing_default_acl_item(grant, actual={"exists": False})),
            ])
        else:
            if not group or group.gid != role.managed_gid:
                raise ValueError("Reconcile the existing role and numeric group identity first")
            entries = self.inventory.grant_inventory(grant.folder)
            if acl_drift_item(grant, entries) or default_acl_drift_item(grant, entries):
                raise ValueError("Reconcile the existing role permissions first")
        if not inherited:
            action = suggested(missing_membership_item(user, role, ()))
            self.memberships.append(replace(action, parameters={
                **action.parameters, "resource_scope": self.root, "managed_root": self.root,
                "user_id": user.id, "role_id": role.id,
            }))

    def ordered(self) -> ActionPlan:
        return ActionPlan(actions=tuple(self.account + self.groups + self.directories +
                                        self.permissions + self.memberships), dry_run=True)
