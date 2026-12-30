"""SSH key ORM models."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, ForeignKey, String, UniqueConstraint, LargeBinary
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin, utc_now
from sftp_access_manager.database.models.identity import RootOwned


if TYPE_CHECKING:
    from sftp_access_manager.database.models import Entitlement, User


class KeyReservation(Base):
    __tablename__ = "key_reservations"
    digest: Mapped[bytes] = mapped_column(LargeBinary, primary_key=True)


class InboundAuthorizedKey(IdMixin, TimestampMixin, Base):
    """Client/user public key allowed to access a managed account."""

    __tablename__ = "inbound_authorized_keys"
    __table_args__ = (
        UniqueConstraint("user_id", "public_key", name="uq_inbound_authorized_keys_user_public_key"),
    )

    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    public_key: Mapped[str] = mapped_column(String(4096), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(255), nullable=False)
    label: Mapped[str | None] = mapped_column(String(255))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    entitlement_id: Mapped[str | None] = mapped_column(ForeignKey("entitlements.id"), index=True)
    entitlement: Mapped["Entitlement | None"] = relationship("Entitlement")
    user: Mapped["User"] = relationship("User", back_populates="inbound_authorized_keys")

    credential: Mapped["PortalCredential | None"] = relationship(
        "PortalCredential", cascade="all, delete-orphan", single_parent=True, back_populates="key"
    )

    @property
    def authorized(self) -> bool:
        return self.enabled and (self.entitlement_id is None or bool(
            self.entitlement and self.entitlement.target_id == self.user_id and self.entitlement.effective
            and (not self.credential or self.credential.valid)
        ))


class ServiceAccountIdentityKey(IdMixin, TimestampMixin, Base):
    """Server-side SSH identity associated with a managed SFTP service account."""

    __tablename__ = "service_account_identity_keys"
    __table_args__ = (
        UniqueConstraint("user_id", "public_key", name="uq_service_account_identity_keys_user_public_key"),
    )

    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    public_key: Mapped[str] = mapped_column(String(4096), nullable=False)
    private_key_reference: Mapped[str] = mapped_column(String(4096), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(255), nullable=False)
    label: Mapped[str | None] = mapped_column(String(255))
    algorithm: Mapped[str | None] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    user: Mapped["User"] = relationship("User", back_populates="service_account_identity_keys")


class PortalCredential(RootOwned, Base):
    """Only server-sealed bytes are retained until pickup."""
    __tablename__ = "portal_credentials"
    key_id: Mapped[str] = mapped_column(ForeignKey("inbound_authorized_keys.id", ondelete="CASCADE"), primary_key=True)
    root_id: Mapped[str] = mapped_column(ForeignKey("managed_sftp_roots.id"), index=True)
    host: Mapped[str] = mapped_column(String(253))
    port: Mapped[int]
    job_id: Mapped[str] = mapped_column(ForeignKey("jobs.id"))
    removal_job_id: Mapped[str | None] = mapped_column(ForeignKey("jobs.id"))
    origin: Mapped[str] = mapped_column(String(16), default="generated", server_default="generated")
    sealed: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    issued_at: Mapped[datetime]
    expires_at: Mapped[datetime] = mapped_column(index=True)
    downloaded_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    key: Mapped[InboundAuthorizedKey] = relationship(back_populates="credential")

    @property
    def valid(self) -> bool:
        return not self.revoked_at and self.expires_at > utc_now().replace(tzinfo=None)
