"""Persistent identity and root boundaries."""
from datetime import datetime

from sqlalchemy import BigInteger, ForeignKey, String
from sftp_access_manager.database.types import json_document_type
from sqlalchemy.orm import Mapped, mapped_column

from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin


class ManagedSftpRoot(IdMixin, TimestampMixin, Base):
    __tablename__ = "managed_sftp_roots"
    path: Mapped[str] = mapped_column(String(4096), unique=True)


class AdministratorRoot(Base):
    __tablename__ = "administrator_roots"
    principal_id: Mapped[str] = mapped_column(ForeignKey("principals.id"), primary_key=True)
    root_id: Mapped[str] = mapped_column(ForeignKey("managed_sftp_roots.id"), primary_key=True)


class EndUserRoot(Base):
    __tablename__ = "end_user_roots"
    provisioning_policy: Mapped[str] = mapped_column(String(16), default="generate", server_default="generate")
    policy_revision: Mapped[int] = mapped_column(default=1, server_default="1")
    enrollment_policy: Mapped[str] = mapped_column(String(16), default="manual", server_default="manual")
    principal_id: Mapped[str] = mapped_column(ForeignKey("principals.id"), primary_key=True)
    root_id: Mapped[str] = mapped_column(ForeignKey("managed_sftp_roots.id"))


class PasswordCredential(TimestampMixin, Base):
    __tablename__ = "password_credentials"
    principal_id: Mapped[str] = mapped_column(ForeignKey("principals.id"), primary_key=True)
    verifier: Mapped[str] = mapped_column(String(256))
    must_change: Mapped[bool]
    failures: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None]
    login_guard: Mapped[dict[str, object]] = mapped_column(json_document_type(), default=dict, server_default="{}")


class LoginDenials(Base):
    """Fixed cardinality current windows. Completed summaries go to the append-only audit log."""
    __tablename__ = "login_denials"
    plane: Mapped[str] = mapped_column(String(16), primary_key=True)
    first_at: Mapped[datetime]
    last_at: Mapped[datetime]
    invalid: Mapped[int] = mapped_column(BigInteger)
    restricted: Mapped[int] = mapped_column(BigInteger)
    capacity: Mapped[int] = mapped_column(BigInteger)


class LoginSession(Base):
    __tablename__ = "login_sessions"
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    principal_id: Mapped[str] = mapped_column(ForeignKey("principals.id"), index=True)
    plane: Mapped[str] = mapped_column(String(16))
    expires_at: Mapped[datetime]
    idle_until: Mapped[datetime]


class RootOwned:
    root_id: Mapped[str | None] = mapped_column(ForeignKey("managed_sftp_roots.id"), index=True)
