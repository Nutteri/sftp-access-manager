"""Central administrative RBAC permission constants."""

from __future__ import annotations

USER_UPDATE = "user.update"
USER_CHANGE_ROOT = "user.change_root"
USER_ENABLE = "user.enable"
USER_SUSPEND = "user.suspend"
USER_EXPIRY = "user.expiry"
USER_CANCEL = "user.cancel"
USER_DISABLE = "user.disable"
USER_DELETE = "user.delete"
PRINCIPAL_READ = "principal.read"
PRINCIPAL_CREATE = "principal.create"
PRINCIPAL_UPDATE = "principal.update"

ADMINISTRATIVE_ROLE_READ = "administrative_role.read"
ADMINISTRATIVE_ROLE_CREATE = "administrative_role.create"
ADMINISTRATIVE_ROLE_UPDATE = "administrative_role.update"
ADMINISTRATIVE_ROLE_ASSIGN = "administrative_role.assign"

ACCESS_ROLE_READ = "access_role.read"
ACCESS_ROLE_CREATE = "access_role.create"
ACCESS_ROLE_UPDATE = "access_role.update"
ACCESS_ROLE_ASSIGN_MEMBER = "access_role.assign_member"
ACCESS_ROLE_REMOVE_MEMBER = "access_role.remove_member"

FOLDER_READ = "folder.read"
FOLDER_CREATE = "folder.create"
FOLDER_UPDATE = "folder.update"

GRANT_READ = "grant.read"
GRANT_CREATE = "grant.create"
GRANT_UPDATE = "grant.update"
GRANT_DISABLE = "grant.disable"
GRANT_ENABLE = "grant.enable"
GRANT_DELETE = "grant.delete"

AUTHORIZED_KEY_READ = "authorized_key.read"
AUTHORIZED_KEY_CREATE = "authorized_key.create"
AUTHORIZED_KEY_UPDATE = "authorized_key.update"

SERVICE_IDENTITY_KEY_READ = "service_identity_key.read"
SERVICE_IDENTITY_KEY_CREATE = "service_identity_key.create"
SERVICE_IDENTITY_KEY_UPDATE = "service_identity_key.update"

JOB_READ = "job.read"
JOB_CREATE = "job.create"
JOB_APPROVE = "job.approve"
JOB_REAPPROVE = "job.reapprove"

INVENTORY_READ = "inventory.read"
DRIFT_READ = "drift.read"
RECONCILE_PLAN_READ = "reconcile_plan.read"
EFFECTIVE_ACCESS_READ = "effective_access.read"
FILESYSTEM_ACCESS_VERIFY = "filesystem_access.verify"
AUDIT_READ = "audit.read"

ENTITLEMENT_MANAGE = "entitlement.manage"
ENTITLEMENT_READ = "entitlement.read"
HUMAN_CREATE = "human.create"
HUMAN_LIFECYCLE = "human.lifecycle"
HUMAN_READ = "human.read"
HUMAN_RESET_PASSWORD = "human.reset_password"
HUMAN_UPDATE = "human.update"
ROOT_CONFIGURE = "root.configure"

KNOWN_PERMISSIONS = frozenset(
    {
        ENTITLEMENT_MANAGE,
        ENTITLEMENT_READ,
        HUMAN_CREATE,
        HUMAN_LIFECYCLE,
        HUMAN_READ,
        HUMAN_RESET_PASSWORD,
        HUMAN_UPDATE,
        ROOT_CONFIGURE,
        USER_UPDATE,
        USER_CHANGE_ROOT,
        USER_ENABLE,
        USER_SUSPEND,
        USER_EXPIRY,
        USER_CANCEL,
        USER_DISABLE,
        USER_DELETE,
        PRINCIPAL_READ,
        PRINCIPAL_CREATE,
        PRINCIPAL_UPDATE,
        ADMINISTRATIVE_ROLE_READ,
        ADMINISTRATIVE_ROLE_CREATE,
        ADMINISTRATIVE_ROLE_UPDATE,
        ADMINISTRATIVE_ROLE_ASSIGN,
        ACCESS_ROLE_READ,
        ACCESS_ROLE_CREATE,
        ACCESS_ROLE_UPDATE,
        ACCESS_ROLE_ASSIGN_MEMBER,
        ACCESS_ROLE_REMOVE_MEMBER,
        FOLDER_READ,
        FOLDER_CREATE,
        FOLDER_UPDATE,
        GRANT_READ,
        GRANT_CREATE,
        GRANT_UPDATE,
        GRANT_DISABLE,
        GRANT_ENABLE,
        GRANT_DELETE,
        AUTHORIZED_KEY_READ,
        AUTHORIZED_KEY_CREATE,
        AUTHORIZED_KEY_UPDATE,
        SERVICE_IDENTITY_KEY_READ,
        SERVICE_IDENTITY_KEY_CREATE,
        SERVICE_IDENTITY_KEY_UPDATE,
        JOB_READ,
        JOB_CREATE,
        JOB_APPROVE,
        JOB_REAPPROVE,
        INVENTORY_READ,
        DRIFT_READ,
        RECONCILE_PLAN_READ,
        EFFECTIVE_ACCESS_READ,
        FILESYSTEM_ACCESS_VERIFY,
        AUDIT_READ,
    }
)
