"""Administrative RBAC repositories."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import delete, select

from sftp_access_manager.database.base import utc_now
from sftp_access_manager.database.models import (
    AdministrativePermission,
    AdministrativeRole,
    AdministrativeRoleAssignment,
    AdministrativeRolePermission,
    AdministrativeScope,
    DbAdministrativeScopeType,
    DbPrincipalType,
    LoginSession,
    Principal,
)
from sftp_access_manager.database.repositories.base import Repository
from sftp_access_manager.rbac.permissions import KNOWN_PERMISSIONS
from sftp_access_manager.rbac.scopes import normalize_path_scope


class AdministrativeRbacError(ValueError):
    """Raised for invalid administrative RBAC persistence operations."""


class PrincipalRepository(Repository):
    """CRUD operations for administrative RBAC principals."""

    def create(
        self,
        *,
        principal_type: DbPrincipalType | str,
        username: str,
        display_name: str | None = None,
        email: str | None = None,
        is_active: bool = True,
        disabled_at: datetime | None = None,
    ) -> Principal:
        principal = Principal(
            principal_type=DbPrincipalType(principal_type),
            username=username,
            display_name=display_name,
            email=email,
            is_active=is_active,
            disabled_at=disabled_at,
        )
        self.session.add(principal)
        self.session.flush()
        return principal

    def get(self, principal_id: str) -> Principal | None:
        return self.session.get(Principal, principal_id)

    def get_by_username(self, username: str) -> Principal | None:
        statement = select(Principal).where(Principal.username == username)
        return self.session.scalars(statement).one_or_none()

    def list(self) -> list[Principal]:
        return list(self.session.scalars(select(Principal).order_by(Principal.username)))

    def disable(self, principal: Principal, *, disabled_at: datetime | None = None) -> Principal:
        if principal.principal_type == DbPrincipalType.SUPERUSER:
            raise AdministrativeRbacError("Protected superuser")
        self.session.execute(delete(LoginSession).where(LoginSession.principal_id == principal.id))
        principal.is_active = False
        principal.disabled_at = disabled_at or utc_now()
        self.session.flush()
        return principal

    def update_metadata(
        self,
        principal: Principal,
        *,
        display_name: str | None,
        email: str | None,
        is_active: bool,
    ) -> Principal:
        """Update mutable administrative-principal metadata."""
        if principal.principal_type == DbPrincipalType.SUPERUSER:
            raise AdministrativeRbacError("Protected superuser")
        if not is_active:
            self.session.execute(delete(LoginSession).where(LoginSession.principal_id == principal.id))
        was_active = principal.is_active
        principal.display_name = display_name
        principal.email = email
        principal.is_active = is_active
        if was_active and not is_active:
            principal.disabled_at = utc_now()
        elif not was_active and is_active:
            principal.disabled_at = None
        self.session.flush()
        return principal


class AdministrativeRoleRepository(Repository):
    """CRUD operations for administrative RBAC roles."""

    def create(
        self,
        *,
        name: str,
        description: str | None = None,
        is_system_role: bool = False,
        is_active: bool = True,
    ) -> AdministrativeRole:
        role = AdministrativeRole(
            name=name,
            description=description,
            is_system_role=is_system_role,
            is_active=is_active,
        )
        self.session.add(role)
        self.session.flush()
        return role

    def get(self, role_id: str) -> AdministrativeRole | None:
        return self.session.get(AdministrativeRole, role_id)

    def get_by_name(self, name: str) -> AdministrativeRole | None:
        statement = select(AdministrativeRole).where(AdministrativeRole.name == name)
        return self.session.scalars(statement).one_or_none()

    def list(self) -> list[AdministrativeRole]:
        return list(self.session.scalars(select(AdministrativeRole).order_by(AdministrativeRole.name)))

    def attach_permission(
        self,
        role: AdministrativeRole,
        permission: AdministrativePermission,
    ) -> AdministrativeRolePermission:
        existing = self.session.scalars(
            select(AdministrativeRolePermission).where(
                AdministrativeRolePermission.role_id == role.id,
                AdministrativeRolePermission.permission_id == permission.id,
            )
        ).one_or_none()
        if existing is not None:
            raise AdministrativeRbacError("administrative role permission already exists")
        role_permission = AdministrativeRolePermission(role=role, permission=permission)
        self.session.add(role_permission)
        self.session.flush()
        return role_permission


class AdministrativePermissionRepository(Repository):
    """CRUD operations for administrative RBAC permissions."""

    def create(self, *, name: str, description: str | None = None) -> AdministrativePermission:
        if name not in KNOWN_PERMISSIONS:
            raise AdministrativeRbacError(f"unknown administrative permission: {name}")
        permission = AdministrativePermission(name=name, description=description)
        self.session.add(permission)
        self.session.flush()
        return permission

    def get(self, permission_id: str) -> AdministrativePermission | None:
        return self.session.get(AdministrativePermission, permission_id)

    def get_by_name(self, name: str) -> AdministrativePermission | None:
        statement = select(AdministrativePermission).where(AdministrativePermission.name == name)
        return self.session.scalars(statement).one_or_none()

    def list(self) -> list[AdministrativePermission]:
        return list(self.session.scalars(select(AdministrativePermission).order_by(AdministrativePermission.name)))


class AdministrativeScopeRepository(Repository):
    """CRUD operations for administrative RBAC scopes."""

    def create(
        self,
        *,
        scope_value: str,
        scope_type: DbAdministrativeScopeType | str = DbAdministrativeScopeType.MANAGED_ROOT_PATH,
        description: str | None = None,
    ) -> AdministrativeScope:
        resolved_scope_type = DbAdministrativeScopeType(scope_type)
        normalized_scope_value = scope_value
        if resolved_scope_type is DbAdministrativeScopeType.MANAGED_ROOT_PATH:
            normalized_scope_value = str(normalize_path_scope(scope_value))
        scope = AdministrativeScope(
            scope_type=resolved_scope_type,
            scope_value=normalized_scope_value,
            description=description,
        )
        self.session.add(scope)
        self.session.flush()
        return scope

    def get(self, scope_id: str) -> AdministrativeScope | None:
        return self.session.get(AdministrativeScope, scope_id)

    def get_by_value(
        self,
        *,
        scope_value: str,
        scope_type: DbAdministrativeScopeType | str = DbAdministrativeScopeType.MANAGED_ROOT_PATH,
    ) -> AdministrativeScope | None:
        resolved_scope_type = DbAdministrativeScopeType(scope_type)
        normalized_scope_value = scope_value
        if resolved_scope_type is DbAdministrativeScopeType.MANAGED_ROOT_PATH:
            normalized_scope_value = str(normalize_path_scope(scope_value))
        statement = select(AdministrativeScope).where(
            AdministrativeScope.scope_type == resolved_scope_type,
            AdministrativeScope.scope_value == normalized_scope_value,
        )
        return self.session.scalars(statement).one_or_none()

    def list(self) -> list[AdministrativeScope]:
        return list(self.session.scalars(select(AdministrativeScope).order_by(AdministrativeScope.scope_value)))


class AdministrativeRoleAssignmentRepository(Repository):
    """CRUD operations for administrative RBAC role assignments."""

    def create(
        self,
        *,
        principal: Principal,
        role: AdministrativeRole,
        scope: AdministrativeScope,
        assigned_by_principal: Principal | None = None,
        is_active: bool = True,
    ) -> AdministrativeRoleAssignment:
        if principal.principal_type is DbPrincipalType.END_USER:
            raise AdministrativeRbacError("end_user principals cannot receive administrative role assignments")
        existing = self.active_assignment(principal=principal, role=role, scope=scope)
        if existing is not None:
            raise AdministrativeRbacError("active administrative role assignment already exists")
        assignment = AdministrativeRoleAssignment(
            principal=principal,
            role=role,
            scope=scope,
            assigned_by_principal=assigned_by_principal,
            is_active=is_active,
        )
        self.session.add(assignment)
        self.session.flush()
        return assignment

    def get(self, assignment_id: str) -> AdministrativeRoleAssignment | None:
        return self.session.get(AdministrativeRoleAssignment, assignment_id)

    def list_for_principal(
        self,
        principal_id: str,
        *,
        active_only: bool = False,
    ) -> list[AdministrativeRoleAssignment]:
        statement = select(AdministrativeRoleAssignment).where(AdministrativeRoleAssignment.principal_id == principal_id)
        if active_only:
            statement = statement.where(AdministrativeRoleAssignment.is_active.is_(True))
        return list(self.session.scalars(statement.order_by(AdministrativeRoleAssignment.created_at)))

    def list(self, *, active_only: bool = False) -> list[AdministrativeRoleAssignment]:
        statement = select(AdministrativeRoleAssignment)
        if active_only:
            statement = statement.where(AdministrativeRoleAssignment.is_active.is_(True))
        return list(self.session.scalars(statement.order_by(AdministrativeRoleAssignment.created_at)))

    def revoke(
        self,
        assignment: AdministrativeRoleAssignment,
        *,
        revoked_at: datetime | None = None,
    ) -> AdministrativeRoleAssignment:
        assignment.is_active = False
        assignment.revoked_at = revoked_at or utc_now()
        self.session.flush()
        return assignment

    def active_assignment(
        self,
        *,
        principal: Principal,
        role: AdministrativeRole,
        scope: AdministrativeScope,
    ) -> AdministrativeRoleAssignment | None:
        statement = select(AdministrativeRoleAssignment).where(
            AdministrativeRoleAssignment.principal_id == principal.id,
            AdministrativeRoleAssignment.role_id == role.id,
            AdministrativeRoleAssignment.scope_id == scope.id,
            AdministrativeRoleAssignment.is_active.is_(True),
        )
        return self.session.scalars(statement).one_or_none()
