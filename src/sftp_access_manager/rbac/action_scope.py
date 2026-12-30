"""Derive persisted review metadata for planned actions."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.rbac.scopes import InvalidScopeError, normalize_path_scope, path_scope_contains


@dataclass(frozen=True, slots=True)
class ActionReviewMetadata:
    """Stable metadata used by authorization checks for a planned action."""

    resource_type: str
    resource_scope: str | None = None
    resource_id: str | None = None
    managed_root: str | None = None


PATH_ACTION_RESOURCE_TYPES = {
    ActionKind.CREATE_DIRECTORY: "folder",
    ActionKind.ENSURE_DIRECTORY: "folder",
    ActionKind.RETIRE_FOLDER: "folder",
    ActionKind.CREATE_FOLDER: "folder",
    ActionKind.REMOVE_ACL: "acl",
    ActionKind.REMOVE_DEFAULT_ACL: "default_acl",
    ActionKind.SET_ACL: "acl",
    ActionKind.SET_DEFAULT_ACL: "default_acl",
}

EXPLICIT_RESOURCE_TYPE_BY_ACTION = {
    ActionKind.CREATE_USER: "user",
    ActionKind.SUSPEND_USER: "user",
    ActionKind.ENABLE_USER: "user",
    ActionKind.SET_USER_EXPIRY: "user",
    ActionKind.DISABLE_USER: "user",
    ActionKind.DELETE_USER: "user",
    ActionKind.DELETE_GROUP: "group",
    ActionKind.CREATE_GROUP: "group",
    ActionKind.ADD_GROUP_MEMBERSHIP: "group_membership",
    ActionKind.ADD_USER_TO_GROUP: "group_membership",
    ActionKind.REMOVE_USER_FROM_GROUP: "group_membership",
    ActionKind.SYNC_AUTHORIZED_KEYS: "authorized_keys",
    ActionKind.REMOVE_AUTHORIZED_KEY: "authorized_keys",
}


def review_metadata_for_action(
    action: PlannedAction,
    *,
    managed_roots: tuple[str, ...] = (),
) -> ActionReviewMetadata:
    """Return stable review metadata for one planned action.

    Scope is derived once from structured parameters. This function does not
    inspect action descriptions or infer customer scope from free-form names.
    """
    explicit_scope = optional_string_parameter(action.parameters, "resource_scope")
    explicit_type = optional_string_parameter(action.parameters, "resource_type")
    explicit_id = optional_string_parameter(action.parameters, "resource_id")
    if explicit_id is None:
        explicit_id = optional_string_parameter(action.parameters, "resource_identifier")
    explicit_managed_root = optional_string_parameter(action.parameters, "managed_root")

    if action.kind in (ActionKind.CREATE_USER, ActionKind.DISABLE_USER, ActionKind.DELETE_USER,
                        ActionKind.SUSPEND_USER, ActionKind.ENABLE_USER, ActionKind.SET_USER_EXPIRY,
                        ActionKind.SYNC_AUTHORIZED_KEYS, ActionKind.REMOVE_AUTHORIZED_KEY):
        normalized_scope = str(normalize_path_scope(explicit_scope)) if explicit_scope is not None else None
        if normalized_scope is not None:
            managed_root = explicit_managed_root or matching_managed_root(normalized_scope, managed_roots)
        else:
            managed_root = single_managed_root(managed_roots)
        return ActionReviewMetadata(
            resource_type=explicit_type or default_resource_type(action),
            resource_scope=normalized_scope or managed_root,
            resource_id=explicit_id or non_path_resource_identifier(action),
            managed_root=managed_root,
        )

    if explicit_scope is not None:
        normalized_scope = str(normalize_path_scope(explicit_scope))
        return ActionReviewMetadata(
            resource_type=explicit_type or default_resource_type(action),
            resource_scope=normalized_scope,
            resource_id=explicit_id,
            managed_root=explicit_managed_root or matching_managed_root(normalized_scope, managed_roots),
        )

    if action.kind in PATH_ACTION_RESOURCE_TYPES:
        path = optional_string_parameter(action.parameters, "path")
        if path is None:
            return ActionReviewMetadata(
                resource_type=PATH_ACTION_RESOURCE_TYPES[action.kind],
                resource_id=explicit_id,
                managed_root=explicit_managed_root,
            )
        normalized_path = str(normalize_path_scope(path))
        return ActionReviewMetadata(
            resource_type=PATH_ACTION_RESOURCE_TYPES[action.kind],
            resource_scope=normalized_path,
            resource_id=explicit_id,
            managed_root=explicit_managed_root or matching_managed_root(normalized_path, managed_roots),
        )

    return ActionReviewMetadata(
        resource_type=explicit_type or default_resource_type(action),
        resource_scope=None,
        resource_id=explicit_id or non_path_resource_identifier(action),
        managed_root=explicit_managed_root,
    )


def default_resource_type(action: PlannedAction) -> str:
    """Return the default resource type for an action kind."""
    if action.kind in PATH_ACTION_RESOURCE_TYPES:
        return PATH_ACTION_RESOURCE_TYPES[action.kind]
    return EXPLICIT_RESOURCE_TYPE_BY_ACTION.get(action.kind, action.kind.value)


def optional_string_parameter(parameters: dict[str, Any], key: str) -> str | None:
    """Return a non-empty string parameter when present."""
    value = parameters.get(key)
    if value is None:
        return None
    if isinstance(value, PurePosixPath):
        return value.as_posix()
    if not isinstance(value, str):
        return None
    if not value:
        return None
    return value


def non_path_resource_identifier(action: PlannedAction) -> str | None:
    """Return a stable non-scope identifier without inferring authorization scope."""
    if action.kind in (ActionKind.CREATE_USER, ActionKind.DISABLE_USER, ActionKind.DELETE_USER,
                        ActionKind.SUSPEND_USER, ActionKind.ENABLE_USER, ActionKind.SET_USER_EXPIRY):
        return optional_string_parameter(action.parameters, "username")
    if action.kind in (ActionKind.CREATE_GROUP, ActionKind.DELETE_GROUP):
        return optional_string_parameter(action.parameters, "group")
    if action.kind in (ActionKind.ADD_GROUP_MEMBERSHIP, ActionKind.ADD_USER_TO_GROUP, ActionKind.REMOVE_USER_FROM_GROUP):
        username = optional_string_parameter(action.parameters, "username")
        group = optional_string_parameter(action.parameters, "group")
        if username is not None and group is not None:
            return f"{username}:{group}"
    if action.kind in (ActionKind.SYNC_AUTHORIZED_KEYS, ActionKind.REMOVE_AUTHORIZED_KEY):
        return optional_string_parameter(action.parameters, "target_user")
    return None


def matching_managed_root(path: str, managed_roots: tuple[str, ...]) -> str | None:
    """Return the closest managed root containing a normalized path."""
    matches: list[str] = []
    for root in managed_roots:
        try:
            normalized_root = str(normalize_path_scope(root))
            if path_scope_contains(normalized_root, path):
                matches.append(normalized_root)
        except InvalidScopeError:
            continue
    if not matches:
        return None
    return max(matches, key=len)


def single_managed_root(managed_roots: tuple[str, ...]) -> str | None:
    """Return one normalized managed root when user review scope is unambiguous."""
    normalized_roots: set[str] = set()
    for root in managed_roots:
        try:
            normalized_roots.add(str(normalize_path_scope(root)))
        except InvalidScopeError:
            continue
    if len(normalized_roots) != 1:
        return None
    return normalized_roots.pop()
