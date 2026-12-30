"""Persistent audit-event storage services."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sftp_access_manager.database.models import AuditEvent
from sftp_access_manager.database.repositories import AuditEventRepository


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """Audit event data before persistence."""

    actor: str
    action: str
    target_type: str
    target_id: str | None = None
    result: str | None = None
    message: str | None = None
    metadata: dict[str, object] | None = None
    details: dict[str, object] | None = None
    timestamp: datetime | None = None


class AuditEventStore:
    """Persistent append-only audit event store."""

    def __init__(self, repository: AuditEventRepository) -> None:
        self.repository = repository

    def append(self, record: AuditRecord) -> AuditEvent:
        """Append an audit event."""
        return self.repository.create(
            actor=record.actor,
            action=record.action,
            target_type=record.target_type,
            target_id=record.target_id,
            result=record.result,
            message=record.message,
            metadata=record.metadata,
            details=record.details,
            timestamp=record.timestamp,
        )

    def list_events(self) -> list[AuditEvent]:
        """Return all audit events in chronological order."""
        return self.repository.list()

    def list_for_target(self, *, target_type: str, target_id: str) -> list[AuditEvent]:
        """Return audit events for one target in chronological order."""
        return self.repository.list_for_target(target_type=target_type, target_id=target_id)
