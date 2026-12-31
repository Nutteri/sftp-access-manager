"""Single planned Linux-side operation."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class ActionKind(StrEnum):
    """Supported planned action categories."""

    CREATE_USER = "create_user"
    SUSPEND_USER = "suspend_user"
    ENABLE_USER = "enable_user"
    SET_USER_EXPIRY = "set_user_expiry"
    DISABLE_USER = "disable_user"
    DELETE_USER = "delete_user"
    CREATE_GROUP = "create_group"
    DELETE_GROUP = "delete_group"
    ADD_GROUP_MEMBERSHIP = "add_group_membership"
    ADD_USER_TO_GROUP = "add_user_to_group"
    REMOVE_USER_FROM_GROUP = "remove_user_from_group"
    CREATE_DIRECTORY = "create_directory"
    ENSURE_DIRECTORY = "ensure_directory"
    RETIRE_FOLDER = "retire_folder"
    CREATE_FOLDER = "create_folder"
    SET_OWNERSHIP = "set_ownership"
    SET_MODE = "set_mode"
    SET_ACL = "set_acl"
    SET_DEFAULT_ACL = "set_default_acl"
    SYNC_AUTHORIZED_KEYS = "sync_authorized_keys"
    REMOVE_AUTHORIZED_KEY = "remove_authorized_key"
    TERMINATE_SFTP_SESSIONS = "terminate_sftp_sessions"
    VERIFY_GRANT_ACCESS = "verify_grant_access"
    REMOVE_ACL = "remove_acl"
    REMOVE_DEFAULT_ACL = "remove_default_acl"
    SET_SELINUX_CONTEXT = "set_selinux_context"
    VALIDATE_SSHD_CONFIG = "validate_sshd_config"
    RELOAD_SSHD = "reload_sshd"


@dataclass(frozen=True, slots=True)
class PlannedAction:
    """One validated operation to be executed by the provisioning plane."""

    kind: ActionKind
    description: str
    parameters: dict[str, Any] = field(default_factory=dict)
    destructive: bool = False
    requires_approval: bool = False
    directory_review: str | None = None
