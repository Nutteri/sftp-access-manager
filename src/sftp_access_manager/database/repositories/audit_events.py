"""Audit event repository."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select

from sftp_access_manager.database.models import AuditEvent
from sftp_access_manager.database.repositories.base import Repository


class AuditEventRepository(Repository):
    """Append-only persistence operations for audit events."""

    def create(
        self,
        *,
        actor: str,
        action: str,
        target_type: str,
        target_id: str | None = None,
        result: str | None = None,
        message: str | None = None,
        metadata: dict[str, object] | None = None,
        details: dict[str, object] | None = None,
        timestamp: datetime | None = None,
    ) -> AuditEvent:
        event = AuditEvent(
            actor=actor,
            action=action,
            target_type=target_type,
            target_id=target_id,
            result=result,
            message=message,
            metadata_json=metadata or {},
            details=details or {},
        )
        if timestamp is not None:
            event.timestamp = timestamp
        self.session.add(event)
        self.session.flush()
        return event

    def get(self, event_id: str) -> AuditEvent | None:
        return self.session.get(AuditEvent, event_id)

    def list(self) -> list[AuditEvent]:
        statement = select(AuditEvent).order_by(AuditEvent.timestamp, AuditEvent.created_at)
        return list(self.session.scalars(statement))

    def recent_filesystem_checks(self, folder_id: str, limit: int = 100) -> list[AuditEvent]:
        statement = select(AuditEvent).where(
            AuditEvent.action == "filesystem_access_verified", AuditEvent.target_type == "folder",
            AuditEvent.target_id == folder_id,
        ).order_by(AuditEvent.timestamp.desc(), AuditEvent.id.desc()).limit(limit)
        return list(self.session.scalars(statement))

    def list_for_target(self, *, target_type: str, target_id: str) -> list[AuditEvent]:
        statement = (
            select(AuditEvent)
            .where(AuditEvent.target_type == target_type, AuditEvent.target_id == target_id)
            .order_by(AuditEvent.timestamp, AuditEvent.created_at)
        )
        return list(self.session.scalars(statement))
