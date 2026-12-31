"""Folder ORM model."""

from __future__ import annotations

from sqlalchemy import Boolean, Integer, String, false, true
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sftp_access_manager.database.models.identity import RootOwned
from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin


class Folder(RootOwned, IdMixin, TimestampMixin, Base):
    """Managed folder desired state."""

    __tablename__ = "folders"

    path: Mapped[str] = mapped_column(String(4096), unique=True, index=True, nullable=False)
    owner: Mapped[str] = mapped_column(String(32), nullable=False)
    group: Mapped[str] = mapped_column(String(32), nullable=False)
    mode: Mapped[int] = mapped_column(Integer, nullable=False)
    directory_identity: Mapped[str | None] = mapped_column(String(64))
    directory_uncertain: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    directory_creator: Mapped[str | None] = mapped_column(String(64))
    description: Mapped[str | None] = mapped_column(String(255))

    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    retired: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    retirement_job_id: Mapped[str | None] = mapped_column(String(64))

    permission_grants: Mapped[list["PermissionGrant"]] = relationship(
        "PermissionGrant",
        back_populates="folder",
        cascade="all, delete-orphan",
    )
    sftp_root_users: Mapped[list["User"]] = relationship(
        "User",
        back_populates="sftp_root_folder",
    )
