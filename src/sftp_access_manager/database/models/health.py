"""Latest successful observations and latest attempt per selected root."""
from sqlalchemy import ForeignKey
from sqlalchemy.orm import Mapped, mapped_column

from sftp_access_manager.database.base import Base
from sftp_access_manager.database.models.identity import RootOwned
from sftp_access_manager.database.types import json_document_type


class HealthSnapshot(RootOwned, Base):
    __tablename__ = "health_snapshots"
    root_id: Mapped[str] = mapped_column(ForeignKey("managed_sftp_roots.id"), primary_key=True)
    evidence: Mapped[dict[str, object]] = mapped_column(json_document_type())
