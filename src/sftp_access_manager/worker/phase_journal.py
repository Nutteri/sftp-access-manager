"""Write a durable start before work while the outer transaction holds the root lock."""
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.database.models import AuditEvent
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.worker.scheduled import record


def unfinished(db: Session, phase: str) -> AuditEvent | None:
    root = db.info["root_id"]
    row = db.scalar(select(AuditEvent).where(
        AuditEvent.root_id == root, AuditEvent.target_type == "managed_root", AuditEvent.target_id == root,
        AuditEvent.actor == "scheduler",
        AuditEvent.action.in_(("scheduled_" + phase, "scheduler_started_" + phase)),
    ).order_by(AuditEvent.timestamp.desc(), AuditEvent.action.desc()).limit(1))
    return row if row and row.action == "scheduler_started_" + phase else None


def start(db: Session, phase: str) -> None:
    previous = unfinished(db, phase)
    now = datetime.now(UTC).replace(tzinfo=None)
    if previous:
        record(db, phase, "failed", {"error_type": "Interrupted", "start_id": previous.id})
        db.flush()
        now = datetime.now(UTC).replace(tzinfo=None)
    db.add(AuditEvent(actor="scheduler", action="scheduler_started_" + phase, target_type="managed_root",
                      target_id=db.info["root_id"], result="started", timestamp=now))


def journal(factory: sessionmaker[Session], db: Session, phase: str) -> None:
    # Production uses PostgreSQL. A second session on in-memory SQLite shares the transaction.
    if db.get_bind().dialect.name == "postgresql":
        with factory.begin() as writer:
            bind_worker(writer, db.info["root_path"])
            if writer.info["root_id"] != db.info["root_id"]:
                raise ValueError("Scheduler scope changed")
            start(writer, phase)
