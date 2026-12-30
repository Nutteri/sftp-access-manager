"""Permission grant ORM model."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, Index, String, UniqueConstraint, true
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sftp_access_manager.database.models.identity import RootOwned
from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin
from sftp_access_manager.database.models.enums import DbPermission


class PermissionGrant(RootOwned, IdMixin, TimestampMixin, Base):
    """Role permission on a managed folder desired state."""

    __tablename__ = "permission_grants"
    __table_args__ = (
        Index("ix_grant_expiry", "enabled", "expires_at"),
        UniqueConstraint(
            "role_id",
            "folder_id",
            "permission",
            name="uq_permission_grants_role_folder_permission",
        ),
    )

    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id"), nullable=False)
    folder_id: Mapped[str] = mapped_column(ForeignKey("folders.id"), nullable=False)
    permission: Mapped[DbPermission] = mapped_column(
        Enum(
            DbPermission,
            values_callable=lambda permissions: [permission.value for permission in permissions],
            native_enum=False,
        ),
        nullable=False,
    )
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true(), nullable=False)
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    disabled_by: Mapped[str | None] = mapped_column(String(255))
    disable_reason: Mapped[str | None] = mapped_column(String(512))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    scheduled_by: Mapped[str | None] = mapped_column(String(255))
    schedule_reason: Mapped[str | None] = mapped_column(String(512))

    @property
    def expiry_utc(self) -> datetime | None:
        value = self.expires_at
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

    @property
    def access_enabled(self) -> bool:
        deadline = self.expiry_utc
        return self.enabled and (deadline is None or deadline > datetime.now(UTC))

    recursive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    role: Mapped["Role"] = relationship("Role", back_populates="permission_grants")
    folder: Mapped["Folder"] = relationship("Folder", back_populates="permission_grants")
