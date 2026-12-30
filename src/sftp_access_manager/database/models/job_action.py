"""Persistent planned job action approval and apply state."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, ForeignKey, Integer, String, UniqueConstraint, false
from sqlalchemy.orm import Mapped, mapped_column

from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin
from sftp_access_manager.database.types import json_document_type


class JobAction(IdMixin, TimestampMixin, Base):
    """One planned action attached to a durable job."""

    __tablename__ = "job_actions"
    __table_args__ = (UniqueConstraint("job_id", "action_index", name="uq_job_actions_job_action_index"),)

    job_id: Mapped[str] = mapped_column(ForeignKey("jobs.id"), nullable=False)
    action_index: Mapped[int] = mapped_column(Integer, nullable=False)
    action_kind: Mapped[str] = mapped_column(String(64), nullable=False)
    canonical_action_kind: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[dict[str, object]] = mapped_column(json_document_type(), nullable=False)
    planned_action_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str | None] = mapped_column(String(64))
    resource_scope: Mapped[str | None] = mapped_column(String(4096))
    resource_id: Mapped[str | None] = mapped_column(String(255))
    managed_root: Mapped[str | None] = mapped_column(String(4096))
    lifecycle_closed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    approval_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    approved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    approved_by: Mapped[str | None] = mapped_column(String(255))
    approved_at: Mapped[datetime | None] = mapped_column()
    approval_reason: Mapped[str | None] = mapped_column(String(1024))
    apply_status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    applied_at: Mapped[datetime | None] = mapped_column()
    applied_by: Mapped[str | None] = mapped_column(String(255))
    apply_error: Mapped[str | None] = mapped_column(String(2048))
    execution_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
