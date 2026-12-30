"""Root-scoped, time-bounded expiry observations. No password material."""
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.health import FRESH_FOR
from sftp_access_manager.database.models import AuditEvent, User


def latest(db: Session, user: User) -> AuditEvent | None:
    return db.scalar(select(AuditEvent).where(
        AuditEvent.root_id == db.info["root_id"], AuditEvent.actor == "host-expiry",
        AuditEvent.action == "login_expiry_observed", AuditEvent.target_type == "user",
        AuditEvent.target_id == user.id,
    ).order_by(AuditEvent.timestamp.desc(), AuditEvent.id.desc()).limit(1))


def usable(event: AuditEvent, user: User, now: datetime, age: timedelta = FRESH_FOR) -> bool:
    at = event.timestamp.replace(tzinfo=UTC)
    return (event.root_id == user.root_id and event.target_id == user.id
            and event.metadata_json.get("revision") == user.updated_at.isoformat()
            and timedelta() <= now - at < age)


def observed(event: AuditEvent, user: User, uid: int, now: datetime) -> tuple[str, ...] | None:
    if (usable(event, user, now) and event.metadata_json.get("uid") == uid
            and event.result in {"blocked", "unblocked"}):
        return (event.result,)
    return None
