"""One durable execution slot per registered customer root."""
from datetime import datetime

from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from sftp_access_manager.database.base import Base


class WorkerSlot(Base):
    __tablename__ = "worker_slots"

    root_id: Mapped[str] = mapped_column(ForeignKey("managed_sftp_roots.id"), primary_key=True)
    instance: Mapped[str] = mapped_column(String(36))
    heartbeat_at: Mapped[datetime]
    state: Mapped[str] = mapped_column(String(24))
    token: Mapped[str | None] = mapped_column(String(36))
    action_id: Mapped[str | None] = mapped_column(ForeignKey("job_actions.id"))
    action_hash: Mapped[str | None] = mapped_column(String(64))
    claimed_at: Mapped[datetime | None]
