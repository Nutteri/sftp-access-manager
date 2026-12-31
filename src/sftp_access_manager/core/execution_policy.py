"""Execution capability policy for controlled apply."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from sftp_access_manager.core.models import ActionKind


class ExecutionCapability(StrEnum):
    """Explicit capability categories for controlled execution."""

    FILESYSTEM_CREATE_DIRECTORY = "filesystem_create_directory"
    FOLDER_RETIRE = "folder_retire"
    GROUP_DELETE = "group_delete"
    GROUP_CREATE = "group_create"
    GROUP_MEMBERSHIP_MODIFY = "group_membership_modify"
    GROUP_MEMBERSHIP_REMOVE = "group_membership_remove"
    USER_SUSPEND = "user_suspend"
    USER_ENABLE = "user_enable"
    USER_EXPIRY = "user_expiry"
    USER_DISABLE = "user_disable"
    USER_DELETE = "user_delete"
    USER_CREATE = "user_create"
    ACL_MODIFY_ACCESS = "acl_modify_access"
    ACL_MODIFY_DEFAULT = "acl_modify_default"
    ACL_REMOVE_ACCESS = "acl_remove_access"
    ACL_REMOVE_DEFAULT = "acl_remove_default"
    AUTHORIZED_KEYS_SYNC = "authorized_keys_sync"
    AUTHORIZED_KEYS_REMOVE = "authorized_keys_remove"
    SSHD_CONFIG_MODIFY = "sshd_config_modify"
    SELINUX_MODIFY = "selinux_modify"


class ExecutionPolicyMode(StrEnum):
    """Policy mode scaffolding for current and future execution models."""

    DRY_RUN_ONLY = "dry_run_only"
    APPROVED_SAFE_PRIMITIVES = "approved_safe_primitives"
    RESTRICTED_CAPABILITIES = "restricted_capabilities"
    FUTURE_PRIVILEGED = "future_privileged"


@dataclass(frozen=True, slots=True)
class ExecutionPolicyDecision:
    """One execution policy decision."""

    allowed: bool
    capability: ExecutionCapability
    mode: ExecutionPolicyMode
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class ExecutionPolicy:
    """Capability policy for controlled apply execution."""

    mode: ExecutionPolicyMode = ExecutionPolicyMode.APPROVED_SAFE_PRIMITIVES
    allowed_capabilities: frozenset[ExecutionCapability] = frozenset()
    enforce_expiry: bool = False

    def decide(self, capability: ExecutionCapability) -> ExecutionPolicyDecision:
        """Return whether a capability is allowed by this policy."""
        if self.mode is ExecutionPolicyMode.DRY_RUN_ONLY:
            return ExecutionPolicyDecision(
                allowed=False,
                capability=capability,
                mode=self.mode,
                reason="execution policy is dry-run only",
            )
        if self.mode is ExecutionPolicyMode.APPROVED_SAFE_PRIMITIVES:
            allowed = capability in SAFE_PRIMITIVE_CAPABILITIES
            return ExecutionPolicyDecision(
                allowed=allowed,
                capability=capability,
                mode=self.mode,
                reason=None if allowed else f"capability is not an approved safe primitive: {capability.value}",
            )
        if self.mode is ExecutionPolicyMode.RESTRICTED_CAPABILITIES:
            allowed = capability in self.allowed_capabilities
            return ExecutionPolicyDecision(
                allowed=allowed,
                capability=capability,
                mode=self.mode,
                reason=None if allowed else f"capability is not allowed: {capability.value}",
            )
        return ExecutionPolicyDecision(
            allowed=False,
            capability=capability,
            mode=self.mode,
            reason="future privileged execution mode is not implemented",
        )


SAFE_PRIMITIVE_CAPABILITIES = frozenset(
    {
        ExecutionCapability.FILESYSTEM_CREATE_DIRECTORY,
        ExecutionCapability.GROUP_CREATE,
        ExecutionCapability.GROUP_MEMBERSHIP_MODIFY,
        ExecutionCapability.GROUP_MEMBERSHIP_REMOVE,
        ExecutionCapability.USER_CREATE,
        ExecutionCapability.ACL_MODIFY_ACCESS,
        ExecutionCapability.ACL_MODIFY_DEFAULT,
        ExecutionCapability.AUTHORIZED_KEYS_SYNC,
        ExecutionCapability.AUTHORIZED_KEYS_REMOVE,
    }
)


ACTION_CAPABILITIES = {
    ActionKind.CREATE_DIRECTORY: ExecutionCapability.FILESYSTEM_CREATE_DIRECTORY,
    ActionKind.RETIRE_FOLDER: ExecutionCapability.FOLDER_RETIRE,
    ActionKind.DELETE_GROUP: ExecutionCapability.GROUP_DELETE,
    ActionKind.CREATE_GROUP: ExecutionCapability.GROUP_CREATE,
    ActionKind.ADD_GROUP_MEMBERSHIP: ExecutionCapability.GROUP_MEMBERSHIP_MODIFY,
    ActionKind.REMOVE_USER_FROM_GROUP: ExecutionCapability.GROUP_MEMBERSHIP_REMOVE,
    ActionKind.SUSPEND_USER: ExecutionCapability.USER_SUSPEND,
    ActionKind.ENABLE_USER: ExecutionCapability.USER_ENABLE,
    ActionKind.SET_USER_EXPIRY: ExecutionCapability.USER_EXPIRY,
    ActionKind.DISABLE_USER: ExecutionCapability.USER_DISABLE,
    ActionKind.DELETE_USER: ExecutionCapability.USER_DELETE,
    ActionKind.CREATE_USER: ExecutionCapability.USER_CREATE,
    # Use the existing confined disconnection path and the unprivileged ACL worker.
    ActionKind.TERMINATE_SFTP_SESSIONS: ExecutionCapability.AUTHORIZED_KEYS_REMOVE,
    ActionKind.VERIFY_GRANT_ACCESS: ExecutionCapability.ACL_REMOVE_ACCESS,
    ActionKind.REMOVE_ACL: ExecutionCapability.ACL_REMOVE_ACCESS,
    ActionKind.REMOVE_DEFAULT_ACL: ExecutionCapability.ACL_REMOVE_DEFAULT,
    ActionKind.SET_ACL: ExecutionCapability.ACL_MODIFY_ACCESS,
    ActionKind.SET_DEFAULT_ACL: ExecutionCapability.ACL_MODIFY_DEFAULT,
    ActionKind.SYNC_AUTHORIZED_KEYS: ExecutionCapability.AUTHORIZED_KEYS_SYNC,
    ActionKind.REMOVE_AUTHORIZED_KEY: ExecutionCapability.AUTHORIZED_KEYS_REMOVE,
    ActionKind.VALIDATE_SSHD_CONFIG: ExecutionCapability.SSHD_CONFIG_MODIFY,
    ActionKind.RELOAD_SSHD: ExecutionCapability.SSHD_CONFIG_MODIFY,
    ActionKind.SET_SELINUX_CONTEXT: ExecutionCapability.SELINUX_MODIFY,
}


def capability_for_action_kind(action_kind: ActionKind) -> ExecutionCapability | None:
    """Return the execution capability required by a canonical action kind."""
    return ACTION_CAPABILITIES.get(action_kind)
