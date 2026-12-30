"""Root-owned onboarding intent. Credentials are never draft fields."""
from sqlalchemy import ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin
from sftp_access_manager.database.models.identity import RootOwned
from sftp_access_manager.database.types import json_document_type


class AccessRequest(RootOwned, IdMixin, TimestampMixin, Base):
    __tablename__ = "access_requests"
    __table_args__ = (UniqueConstraint("root_id", "requester_id", "client_ref"),)
    root_id: Mapped[str] = mapped_column(ForeignKey("managed_sftp_roots.id"), index=True)
    requester_id: Mapped[str] = mapped_column(ForeignKey("principals.id"))
    provisioning_job_id: Mapped[str | None] = mapped_column(ForeignKey("jobs.id"))
    submitted_digest: Mapped[str | None] = mapped_column(String(64))
    client_ref: Mapped[str | None] = mapped_column(String(100))
    version: Mapped[int] = mapped_column(default=1)
    status: Mapped[str] = mapped_column(String(16), default="draft")
    intent: Mapped[dict[str, object]] = mapped_column(json_document_type())


class OnboardingDefaults(RootOwned, Base):
    __tablename__ = "onboarding_defaults"
    root_id: Mapped[str] = mapped_column(ForeignKey("managed_sftp_roots.id"), primary_key=True)
    settings: Mapped[dict[str, object]] = mapped_column(json_document_type())
    version: Mapped[int] = mapped_column(default=1)
