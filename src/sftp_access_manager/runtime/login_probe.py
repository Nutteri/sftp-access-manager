"""Observe at most one due restricted account on an idle host-helper tick."""
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.login_evidence import latest, usable
from sftp_access_manager.database.models import AuditEvent, User
from sftp_access_manager.database.repositories import JobActionRepository
from sftp_access_manager.linux.executor import CommandExecutionError, RealCommandExecutor
from sftp_access_manager.linux.host_accounts import account


def observe_one(db: Session, root: HostRoot, executor: RealCommandExecutor) -> None:
    now = datetime.now(UTC)
    for user in db.scalars(select(User).where(User.root_id == db.info["root_id"],
                           (~User.enabled | User.suspended | (User.expires_on <= now.date()))).order_by(User.id)):
        previous = latest(db, user)
        if previous and usable(previous, user, now, timedelta(minutes=5)):
            continue
        result = "unknown"
        uid = None
        try:
            local = account(executor, root, user.username)
            if local:
                uid = local.uid
                if not user.enabled or user.suspended:
                    kind = "suspend_user" if user.suspended else "disable_user"
                    action = JobActionRepository(db).lifecycle_action(user.username, kind)
                    if (not action or not action.approved or action.apply_status != "applied"
                            or action.managed_root != root.path or action.action["parameters"]["uid"] != uid
                            or action.action["parameters"]["user_id"] != user.id):
                        raise ValueError("Unconfirmed restricted account")
                days = executor.account_expiry_days(user.username)
                result = "blocked" if days is not None and 0 < days <= (now.date()-date(1970, 1, 1)).days else "unblocked"
        except (CommandExecutionError, ValueError, KeyError, OSError, RuntimeError):
            result = "unknown"
        db.add(AuditEvent(root_id=user.root_id, actor="host-expiry", action="login_expiry_observed",
                          target_type="user", target_id=user.id, result=result, timestamp=now.replace(tzinfo=None),
                          metadata_json={"revision": user.updated_at.isoformat(), "uid": uid}))
        return
