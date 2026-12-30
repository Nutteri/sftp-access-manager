"""Administrative RBAC ORM models."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Index, text, Boolean, Enum, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin, utc_now
from sftp_access_manager.database.models.enums import DbAdministrativeScopeType, DbPrincipalType


class Principal(IdMixin, TimestampMixin, Base):
    """Management-plane or SFTP-subject principal for administrative RBAC."""

    __tablename__ = "principals"

    __table_args__ = (
        Index("uq_one_superuser", "principal_type", unique=True,
              postgresql_where=text("principal_type = 'superuser'"),
              sqlite_where=text("principal_type = 'superuser'")),
    )
    last_login_at: Mapped[datetime | None]
    created_by_id: Mapped[str | None] = mapped_column(String(64))
    deleted_at: Mapped[datetime | None]
    principal_type: Mapped[DbPrincipalType] = mapped_column(
        Enum(
            DbPrincipalType,
            values_callable=lambda principal_types: [principal_type.value for principal_type in principal_types],
            native_enum=False,
        ),
        nullable=False,
    )
    username: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(255))
    email: Mapped[str | None] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    disabled_at: Mapped[datetime | None] = mapped_column()

    administrative_role_assignments: Mapped[list["AdministrativeRoleAssignment"]] = relationship(
        "AdministrativeRoleAssignment",
        back_populates="principal",
        foreign_keys="AdministrativeRoleAssignment.principal_id",
        cascade="all, delete-orphan",
    )


class AdministrativeRole(IdMixin, TimestampMixin, Base):
    """Management-plane role containing explicit administrative permissions."""

    __tablename__ = "administrative_roles"

    name: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    description: Mapped[str | None] = mapped_column(String(1024))
    is_system_role: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    role_permissions: Mapped[list["AdministrativeRolePermission"]] = relationship(
        "AdministrativeRolePermission",
        back_populates="role",
        cascade="all, delete-orphan",
    )
    assignments: Mapped[list["AdministrativeRoleAssignment"]] = relationship(
        "AdministrativeRoleAssignment",
        back_populates="role",
        cascade="all, delete-orphan",
    )


class AdministrativePermission(IdMixin, Base):
    """Known management-plane permission."""

    __tablename__ = "administrative_permissions"

    name: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    description: Mapped[str | None] = mapped_column(String(1024))
    created_at: Mapped[datetime] = mapped_column(default=utc_now)

    role_permissions: Mapped[list["AdministrativeRolePermission"]] = relationship(
        "AdministrativeRolePermission",
        back_populates="permission",
        cascade="all, delete-orphan",
    )


class AdministrativeRolePermission(IdMixin, Base):
    """Permission attached to an administrative role."""

    __tablename__ = "administrative_role_permissions"
    __table_args__ = (
        UniqueConstraint("role_id", "permission_id", name="uq_administrative_role_permissions_role_permission"),
    )

    role_id: Mapped[str] = mapped_column(ForeignKey("administrative_roles.id"), nullable=False)
    permission_id: Mapped[str] = mapped_column(ForeignKey("administrative_permissions.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)

    role: Mapped[AdministrativeRole] = relationship("AdministrativeRole", back_populates="role_permissions")
    permission: Mapped[AdministrativePermission] = relationship(
        "AdministrativePermission",
        back_populates="role_permissions",
    )


class AdministrativeScope(IdMixin, TimestampMixin, Base):
    """Explicit scope for administrative RBAC decisions."""

    __tablename__ = "administrative_scopes"
    __table_args__ = (
        UniqueConstraint("scope_type", "scope_value", name="uq_administrative_scopes_type_value"),
    )

    scope_type: Mapped[DbAdministrativeScopeType] = mapped_column(
        Enum(
            DbAdministrativeScopeType,
            values_callable=lambda scope_types: [scope_type.value for scope_type in scope_types],
            native_enum=False,
        ),
        nullable=False,
    )
    scope_value: Mapped[str] = mapped_column(String(4096), nullable=False)
    description: Mapped[str | None] = mapped_column(String(1024))

    assignments: Mapped[list["AdministrativeRoleAssignment"]] = relationship(
        "AdministrativeRoleAssignment",
        back_populates="scope",
        cascade="all, delete-orphan",
    )


class AdministrativeRoleAssignment(IdMixin, Base):
    """Administrative role assignment for one principal in one scope."""

    __tablename__ = "administrative_role_assignments"

    principal_id: Mapped[str] = mapped_column(ForeignKey("principals.id"), nullable=False)
    role_id: Mapped[str] = mapped_column(ForeignKey("administrative_roles.id"), nullable=False)
    scope_id: Mapped[str] = mapped_column(ForeignKey("administrative_scopes.id"), nullable=False)
    assigned_by_principal_id: Mapped[str | None] = mapped_column(ForeignKey("principals.id"))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)
    revoked_at: Mapped[datetime | None] = mapped_column()

    principal: Mapped[Principal] = relationship(
        "Principal",
        back_populates="administrative_role_assignments",
        foreign_keys=[principal_id],
    )
    role: Mapped[AdministrativeRole] = relationship("AdministrativeRole", back_populates="assignments")
    scope: Mapped[AdministrativeScope] = relationship("AdministrativeScope", back_populates="assignments")
    assigned_by_principal: Mapped[Principal | None] = relationship("Principal", foreign_keys=[assigned_by_principal_id])
