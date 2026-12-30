"""Root-owned incident occurrences and immutable transition records."""
from datetime import datetime
from sqlalchemy import ForeignKey, ForeignKeyConstraint, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from sftp_access_manager.database.base import Base, IdMixin
from sftp_access_manager.database.models.identity import RootOwned
from sftp_access_manager.database.types import json_document_type


class Finding(RootOwned, IdMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("root_id", "active_key", name="uq_active_finding"),
        UniqueConstraint("root_id", "id", name="uq_finding_identity"),
        ForeignKeyConstraint(["root_id", "previous_id"], ["findings.root_id", "findings.id"],
                             name="fk_finding_previous"),
    )
    root_id: Mapped[str] = mapped_column(ForeignKey("managed_sftp_roots.id"))
    identity: Mapped[str]
    active_key: Mapped[str | None]
    previous_id: Mapped[str | None]
    rule: Mapped[str]
    severity: Mapped[str]
    state: Mapped[str]
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    verified_at: Mapped[datetime | None]
    resolved_at: Mapped[datetime | None]
    comparison: Mapped[dict[str, object]] = mapped_column(json_document_type())
    requester_id: Mapped[str | None]
    expires_at: Mapped[datetime | None]
    reason: Mapped[str | None]
    version: Mapped[int] = mapped_column(default=1)
    __mapper_args__ = {"version_id_col": version}


class FindingEvent(RootOwned, IdMixin, Base):
    __tablename__ = "finding_events"
    __table_args__ = (
        ForeignKeyConstraint(["root_id", "finding_id"], ["findings.root_id", "findings.id"]),
        UniqueConstraint("finding_id", "version", name="uq_finding_event_version"),
    )
    root_id: Mapped[str] = mapped_column(nullable=False)
    finding_id: Mapped[str]
    version: Mapped[int]
    at: Mapped[datetime]
    actor_id: Mapped[str | None]
    actor: Mapped[str]
    action: Mapped[str]
    state: Mapped[str]
    details: Mapped[dict[str, object]] = mapped_column(json_document_type())
