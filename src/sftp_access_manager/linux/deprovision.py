"""Local account expiry and file-preserving deletion for approved actions."""

from __future__ import annotations

from datetime import date, datetime, timezone

from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux.executor import (
    AccountExpiryReader, CommandExecutor, CommandFailedError, command_for_action, disconnect_sftp_sessions, remove_account_keys, request_manager,
)
from sftp_access_manager.linux.groups import GroupAuditLogger, remove_group_membership
from sftp_access_manager.linux.host_accounts import check_role
from sftp_access_manager.linux.identity import UserManagementError, validate_username
from sftp_access_manager.linux.login import require_login
from sftp_access_manager.linux.inventory import parse_passwd


def _check_identity(executor: CommandExecutor, username: str, expected_uid: int | None) -> bool:
    """Check both NSS and the local account database before any mutation."""
    for prefix in (("getent",), ("getent", "-s", "files")):
        try:
            result = executor.run((*prefix, "passwd", username))
        except CommandFailedError as exc:
            if exc.result.returncode == 2 and expected_uid is None:
                continue
            raise
        records = parse_passwd(result.stdout)
        if result.returncode or result.dry_run or len(records) != 1:
            raise UserManagementError("Unable to verify account identity")
        user = records[0]
        if (
            user.username != username
            or user.uid != expected_uid
            or not 1000 <= user.uid < 65534
            or user.shell not in ("/sbin/nologin", "/usr/sbin/nologin")
        ):
            raise UserManagementError("Account identity changed or is not a managed SFTP identity")
    return expected_uid is not None


def _require_expiry(executor: CommandExecutor, username: str, expected: str | None) -> None:
    days = None if expected is None else (date.fromisoformat(expected) - date(1970, 1, 1)).days
    if not isinstance(executor, AccountExpiryReader) or executor.account_expiry_days(username) != days:
        raise UserManagementError("Account expiry could not be verified")


def apply_deprovision(action: PlannedAction, executor: CommandExecutor, *, host_root: HostRoot | None = None,
                      actor: str = "system", audit: GroupAuditLogger | None = None,
                      cleanup: bool = False) -> None:
    """Preserve customer data. Only managed hosts own the external key store."""
    username = validate_username(action.parameters["username"])
    if action.kind not in (ActionKind.DISABLE_USER, ActionKind.DELETE_USER, ActionKind.SUSPEND_USER,
                            ActionKind.ENABLE_USER, ActionKind.SET_USER_EXPIRY):
        raise UserManagementError("Unknown deprovisioning stage")
    uid = action.parameters["uid"]
    if not _check_identity(executor, username, uid):
        if host_root and action.kind is ActionKind.DELETE_USER:
            remove_account_keys(host_root, username)
        return
    if host_root and action.kind in (ActionKind.ENABLE_USER, ActionKind.SET_USER_EXPIRY):
        require_login(host_root, username)
    if action.kind is ActionKind.SET_USER_EXPIRY:
        _require_expiry(executor, username, action.parameters["previous_expiry"])
    if action.kind in (ActionKind.DELETE_USER, ActionKind.ENABLE_USER):
        _require_expiry(executor, username, "1970-01-02")
    if host_root and action.kind is ActionKind.DELETE_USER:
        disconnect_sftp_sessions(host_root, username, uid)
        remove_account_keys(host_root, username)
    groups = action.parameters.get("remove_groups", {}) if cleanup else {}
    if groups and (action.kind is not ActionKind.DISABLE_USER or not audit):
        raise UserManagementError("Membership removal requires audited disablement")
    result = executor.run(command_for_action(action))
    if result.returncode or result.dry_run:
        raise UserManagementError("Account operation did not succeed")
    if action.kind is ActionKind.DELETE_USER:
        _check_identity(executor, username, None)
        if host_root and type(uid) is int:
            request_manager(host_root, username, uid, 'release')
    else:
        _check_identity(executor, username, uid)
        _require_expiry(executor, username, action.parameters.get("expires_on", "1970-01-02"))
        expiry = action.parameters.get("expires_on")
        if host_root and (action.kind in (ActionKind.DISABLE_USER, ActionKind.SUSPEND_USER)
                          or (expiry and date.fromisoformat(expiry) <= datetime.now(timezone.utc).date())):
            disconnect_sftp_sessions(host_root, username, uid)
        for group, gid in groups.items():
            _check_identity(executor, username, uid)
            check_role(executor, group, creating=False, expected_gid=gid)
            remove_group_membership(username, group, executor=executor, verify_absence=True, actor=actor, audit=audit)
