"""Role ORM model."""

from __future__ import annotations

from sqlalchemy import Boolean, String, true, false
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sftp_access_manager.database.models.identity import RootOwned
from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin


class Role(RootOwned, IdMixin, TimestampMixin, Base):
    """Application role desired state."""

    __tablename__ = "roles"

    name: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    linux_group: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(String(255))

    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    retired: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    managed_gid: Mapped[int | None]
    delete_job_id: Mapped[str | None] = mapped_column(String(64))

    users: Mapped[list["User"]] = relationship(
        "User",
        secondary="user_roles",
        back_populates="roles",
    )
    permission_grants: Mapped[list["PermissionGrant"]] = relationship(
        "PermissionGrant",
        back_populates="role",
        cascade="all, delete-orphan",
    )
