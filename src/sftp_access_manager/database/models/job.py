"""Job ORM model."""

from __future__ import annotations

from sqlalchemy import Boolean, String
from sqlalchemy.orm import Mapped, mapped_column

from sftp_access_manager.database.models.identity import RootOwned
from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin
from sftp_access_manager.database.types import json_document_type


class Job(RootOwned, IdMixin, TimestampMixin, Base):
    """Provisioning job desired state and status."""

    __tablename__ = "jobs"

    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    payload: Mapped[dict[str, object]] = mapped_column(json_document_type(), default=dict, nullable=False)
    result: Mapped[dict[str, object]] = mapped_column(json_document_type(), default=dict, nullable=False)
    logs: Mapped[list[str]] = mapped_column(json_document_type(), default=list, nullable=False)
    error: Mapped[str | None] = mapped_column(String(1024))
