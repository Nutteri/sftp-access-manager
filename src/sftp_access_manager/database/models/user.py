"""Managed user ORM model."""

from __future__ import annotations

from datetime import UTC, date, datetime

from sqlalchemy import Boolean, Date, ForeignKey, String, false
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sftp_access_manager.database.models.identity import RootOwned
from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin


class User(RootOwned, IdMixin, TimestampMixin, Base):
    """Managed SFTP user desired state."""

    __tablename__ = "users"

    username: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    description: Mapped[str | None] = mapped_column(String(1024))
    owner: Mapped[str | None] = mapped_column(String(255))
    contact_email: Mapped[str | None] = mapped_column(String(254))
    expires_on: Mapped[date | None] = mapped_column(Date)
    suspended: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())

    @property
    def expired(self) -> bool:
        return self.expires_on is not None and self.expires_on <= datetime.now(UTC).date()

    @property
    def access_enabled(self) -> bool:
        return self.enabled and not self.suspended and not self.expired

    sftp_root_folder_id: Mapped[str | None] = mapped_column(ForeignKey("folders.id"))
    sftp_root_folder: Mapped["Folder | None"] = relationship(
        "Folder",
        back_populates="sftp_root_users",
    )

    roles: Mapped[list["Role"]] = relationship(
        "Role",
        secondary="user_roles",
        back_populates="users",
    )
    inbound_authorized_keys: Mapped[list["InboundAuthorizedKey"]] = relationship(
        "InboundAuthorizedKey",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    service_account_identity_keys: Mapped[list["ServiceAccountIdentityKey"]] = relationship(
        "ServiceAccountIdentityKey",
        back_populates="user",
        cascade="all, delete-orphan",
    )

    @property
    def sftp_root_path(self) -> str | None:
        """Return the linked desired SFTP root path when configured."""
        return None if self.sftp_root_folder is None else self.sftp_root_folder.path
