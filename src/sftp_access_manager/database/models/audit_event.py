"""Audit event ORM model."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import String, Text
from sqlalchemy.orm import Mapped, mapped_column

from sftp_access_manager.database.models.identity import RootOwned
from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin
from sftp_access_manager.database.types import json_document_type


class AuditEvent(RootOwned, IdMixin, TimestampMixin, Base):
    """Append-only audit event."""

    __tablename__ = "audit_events"

    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str | None] = mapped_column(Text().with_variant(String(64), "sqlite"))
    result: Mapped[str | None] = mapped_column(String(64))
    message: Mapped[str | None] = mapped_column(Text().with_variant(String(1024), "sqlite"))
    metadata_json: Mapped[dict[str, object]] = mapped_column(
        "metadata",
        json_document_type(),
        default=dict,
        nullable=False,
    )
    timestamp: Mapped[datetime] = mapped_column(default=lambda: datetime.now(UTC), nullable=False)
    details: Mapped[dict[str, object]] = mapped_column(json_document_type(), default=dict, nullable=False)
