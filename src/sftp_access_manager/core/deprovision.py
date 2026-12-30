"""Persisted, separately reviewed stages of managed account retirement."""

from __future__ import annotations

from datetime import UTC, date, datetime

from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.core.validators import validate_linux_group_name, validate_linux_username
from sftp_access_manager.database.models import JobAction, User
from sftp_access_manager.database.repositories import JobActionRepository, UserRepository
from sftp_access_manager.errors.validation import ValidationError

STAGES = (
    ActionKind.DISABLE_USER, ActionKind.DELETE_USER, ActionKind.SUSPEND_USER,
    ActionKind.ENABLE_USER, ActionKind.SET_USER_EXPIRY,
)
STAGE_NAMES = tuple(stage.value for stage in STAGES)


def transition_conflict(user: User, stage: ActionKind, disable: JobAction | None) -> str | None:
    if stage is ActionKind.DELETE_USER:
        if user.enabled or user.suspended or not disable or disable.apply_status != "applied":
            return "Complete the disable job before requesting deletion"
    if stage is ActionKind.ENABLE_USER:
        if user.enabled:
            return "Account is already enabled"
    if stage is ActionKind.SUSPEND_USER and not user.access_enabled:
        return "Only active accounts can be suspended"
    if stage is ActionKind.SET_USER_EXPIRY and (disable or not user.enabled or user.suspended):
        return "Change the expiry when enabling this account"
    return None


def removal_groups(user: User) -> dict[str, int]:
    groups: dict[str, int] = {}
    for role in user.roles:
        if role.retired or role.managed_gid is None:
            continue
        if role.root_id != user.root_id:
            raise ValueError("Check managed role ownership and numeric identity before disabling")
        groups[role.linux_group] = role.managed_gid
    return groups


def validate_stage(action: PlannedAction, roots: tuple[str, ...]) -> None:
    params = action.parameters
    if not action.destructive or not action.requires_approval or action.kind not in STAGES:
        raise ValueError("Account retirement requires destructive action review")
    expected = {"username", "user_id", "uid", "resource_scope", "reason"}
    if action.kind in (ActionKind.ENABLE_USER, ActionKind.SET_USER_EXPIRY):
        expected.add("expires_on")
        expiry = params.get("expires_on")
        if expiry is not None and (
            not isinstance(expiry, str) or date.fromisoformat(expiry).isoformat() != expiry
            or date.fromisoformat(expiry) <= datetime.now(UTC).date()
        ):
            raise ValueError("Expiry must be a future UTC date")
        if expiry is not None and params.get("uid") is None:
            raise ValueError("Provision the Linux user before setting an expiry")
    if action.kind is ActionKind.SET_USER_EXPIRY:
        expected.add("previous_expiry")
        previous = params.get("previous_expiry")
        if previous is not None and (not isinstance(previous, str) or date.fromisoformat(previous).isoformat() != previous):
            raise ValueError("Invalid previous expiry")
    if action.kind is ActionKind.DISABLE_USER and params.get("defer_memberships") is True:
        expected.add("defer_memberships")
    elif action.kind is ActionKind.DISABLE_USER and "remove_groups" in params:
        expected.add("remove_groups")
        groups = params["remove_groups"]
        if not isinstance(groups, dict) or not groups or params.get("uid") is None:
            raise ValueError("Expected reviewed role memberships")
        for group, gid in groups.items():
            if (not isinstance(group, str) or not group.startswith("sftp_")
                    or type(gid) is not int or not 1000 <= gid < 65534):
                raise ValueError("Invalid managed group identity")
            try:
                validate_linux_group_name(group)
            except ValidationError as exc:
                raise ValueError("Invalid managed group name") from exc
    if set(params) != expected:
        raise ValueError("Unexpected account retirement parameters")
    for key in ("username", "user_id", "resource_scope", "reason"):
        if not isinstance(params[key], str) or not params[key].strip():
            raise ValueError(f"Invalid {key}")
    try:
        validate_linux_username(params["username"])
    except ValidationError as exc:
        raise ValueError(str(exc)) from exc
    uid = params["uid"]
    if params["username"] in {"root", "nobody"} or (
        uid is not None and (type(uid) is not int or not 1000 <= uid < 65534)
    ):
        raise ValueError("Protected account")
    if params["resource_scope"] not in roots:
        raise ValueError("Account retirement requires a configured managed root")


def matches_disable(disable: JobAction | None, user: User, uid: int | None, root: str) -> bool:
    if disable is None or not disable.approved or disable.apply_status != "applied" or user.enabled:
        return False
    params = disable.action.get("parameters")
    return (
        isinstance(params, dict)
        and params.get("user_id") == user.id
        and params.get("username") == user.username
        and "uid" in params and params["uid"] == uid
        and params.get("resource_scope") == root
    )


def retirement_plan(
    user: User, stage: ActionKind, uid: int | None, root: str, reason: str, expires_on: date | None = None,
    *, may_remove: bool = True,
) -> ActionPlan:
    verb = {
        ActionKind.DISABLE_USER: "Disable", ActionKind.DELETE_USER: "Delete",
        ActionKind.ENABLE_USER: "Enable", ActionKind.SUSPEND_USER: "Suspend",
        ActionKind.SET_USER_EXPIRY: "Change expiry for",
    }[stage]
    extra: dict[str, object] = {}
    if stage is ActionKind.DISABLE_USER and uid is not None:
        groups = removal_groups(user)
        if groups and not may_remove:
            extra["defer_memberships"] = True
            verb += " (separate membership review required)"
        elif groups:
            extra["remove_groups"] = groups
            verb += " and, where permitted, remove memberships in " + ", ".join(sorted(groups)) + " for"
    if stage in (ActionKind.ENABLE_USER, ActionKind.SET_USER_EXPIRY):
        extra["expires_on"] = expires_on.isoformat() if expires_on else None
        verb += f" (expiry {expires_on or 'never'})"
    if stage is ActionKind.SET_USER_EXPIRY:
        extra["previous_expiry"] = user.expires_on.isoformat() if user.expires_on else None
    target = f"UID {uid}" if uid is not None else "no Linux account observed"
    action = PlannedAction(
        kind=stage,
        description=f"{verb} {user.username} ({target}). Preserve files. Reason: {reason}",
        parameters={"username": user.username, "user_id": user.id, "uid": uid,
                    "resource_scope": root, "reason": reason, **extra},
        destructive=True,
        requires_approval=True,
    )
    validate_stage(action, (root,))
    return ActionPlan(actions=(action,), dry_run=True)


def retirement_guard(
    action: PlannedAction, record: JobAction, repository: JobActionRepository, roots: tuple[str, ...]
) -> str | None:
    """Hold the user lock through dispatch. Block stale provisioning even after deletion."""
    params = action.parameters
    username = params.get("target_user") if action.kind in (
        ActionKind.SYNC_AUTHORIZED_KEYS, ActionKind.REMOVE_AUTHORIZED_KEY
    ) else params.get("username")
    if not isinstance(username, str):
        return "Missing retirement target" if action.kind in STAGES else None
    user = UserRepository(repository.session).lock_by_username(username)
    disable = repository.lifecycle_action(username, ActionKind.DISABLE_USER.value)
    if action.kind not in STAGES:
        if (action.kind is ActionKind.REMOVE_USER_FROM_GROUP and user and not user.enabled
                and not user.suspended and disable and disable.apply_status == "applied"
                and disable.approved and disable.managed_root in roots and "review_scopes" in params):
            from sftp_access_manager.database.models import Job
            job = repository.session.get(Job, record.job_id)
            if (job and user.root_id and job.root_id == user.root_id
                    and job.payload.get("workflow") == "finding_repair"
                    and disable.action["parameters"].get("user_id") == user.id):
                return None
        if disable is not None or (user is not None and (user.suspended or user.expired)):
            return "Account access is restricted"
        if user is not None and user.expires_on and action.kind == ActionKind.CREATE_USER:
            return "Re-provisioning requires explicit review of the existing expiry"
        return None
    try:
        validate_stage(action, roots)
    except ValueError as exc:
        return str(exc)
    if user is None or user.id != params["user_id"]:
        return "Managed account identity changed"
    if (
        record.resource_scope != params["resource_scope"]
        or record.managed_root != params["resource_scope"]
        or record.resource_id != username
        or record.resource_type != "user"
        or record.action_kind != action.kind.value
        or not record.approval_required
    ):
        return "Retirement review metadata mismatch"
    if repository.pending_lifecycle(username, STAGE_NAMES) != record:
        return "Lifecycle request is no longer current"
    conflict = transition_conflict(user, action.kind, disable)
    if conflict:
        return conflict
    if action.kind is ActionKind.DISABLE_USER and params["uid"] is not None:
        try:
            if not params.get("defer_memberships") and removal_groups(user) != params.get("remove_groups", {}):
                return "Managed memberships changed after review"
        except ValueError as exc:
            return str(exc)
    if action.kind is ActionKind.SET_USER_EXPIRY:
        previous = user.expires_on.isoformat() if user.expires_on else None
        if params["previous_expiry"] != previous:
            return "Account expiry changed after review"
    if action.kind is ActionKind.ENABLE_USER:
        restriction = disable or repository.lifecycle_action(username, ActionKind.SUSPEND_USER.value)
        if restriction and not matches_disable(restriction, user, params["uid"], params["resource_scope"]):
            return "Restricted account identity changed"
        if not restriction and params["uid"] is not None:
            return "Disable this existing Linux account through the worker before enabling it"
    if action.kind is ActionKind.DELETE_USER and not matches_disable(
        disable, user, params["uid"], params["resource_scope"]
    ):
        return "Disable this account successfully before removal"
    return None
