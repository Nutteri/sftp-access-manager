"""Explicit, idempotent administrative RBAC bootstrap seeding."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from sqlalchemy.orm import Session

from sftp_access_manager.config.settings import Settings
from sftp_access_manager.database.models import (
    AdministrativePermission,
    AdministrativeRole,
    AdministrativeScope,
    DbPrincipalType,
    Principal,
)
from sftp_access_manager.database.repositories import (
    AdministrativePermissionRepository,
    AdministrativeRbacError,
    AdministrativeRoleRepository,
    AdministrativeScopeRepository,
    PrincipalRepository,
)
from sftp_access_manager.rbac import permissions as p

PLATFORM_ADMIN = "platform_admin"
READ_ONLY_AUDITOR = "read_only_auditor"
APPROVAL_OPERATOR = "approval_operator"
ACCESS_MANAGER = "access_manager"

# The same root-scoped read bundle backs the access overview for all four roles.
ACCESS_READ = frozenset({
    p.HUMAN_READ, p.ENTITLEMENT_READ, p.PRINCIPAL_READ, p.ACCESS_ROLE_READ, p.FOLDER_READ,
    p.GRANT_READ, p.EFFECTIVE_ACCESS_READ, p.AUTHORIZED_KEY_READ, p.JOB_READ,
})
SYSTEM_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    PLATFORM_ADMIN: p.KNOWN_PERMISSIONS,
    READ_ONLY_AUDITOR: ACCESS_READ | {
        p.INVENTORY_READ, p.DRIFT_READ, p.RECONCILE_PLAN_READ, p.AUDIT_READ, p.SERVICE_IDENTITY_KEY_READ,
    },
    APPROVAL_OPERATOR: ACCESS_READ | {p.JOB_APPROVE},
    ACCESS_MANAGER: ACCESS_READ | {
        p.HUMAN_CREATE, p.HUMAN_UPDATE, p.HUMAN_LIFECYCLE, p.ENTITLEMENT_MANAGE,
        p.PRINCIPAL_CREATE, p.USER_UPDATE, p.USER_ENABLE, p.USER_SUSPEND, p.USER_EXPIRY,
        p.USER_CANCEL, p.USER_DISABLE, p.USER_DELETE,
        p.ACCESS_ROLE_CREATE, p.ACCESS_ROLE_UPDATE, p.ACCESS_ROLE_ASSIGN_MEMBER, p.ACCESS_ROLE_REMOVE_MEMBER,
        p.FOLDER_CREATE, p.FOLDER_UPDATE, p.GRANT_CREATE, p.GRANT_UPDATE, p.GRANT_DISABLE,
        p.GRANT_ENABLE, p.GRANT_DELETE, p.INVENTORY_READ, p.DRIFT_READ, p.RECONCILE_PLAN_READ,
        p.FILESYSTEM_ACCESS_VERIFY, p.JOB_CREATE, p.SERVICE_IDENTITY_KEY_READ,
    },
}

SYSTEM_ROLE_DESCRIPTIONS = {
    PLATFORM_ADMIN: "Full explicit administrative RBAC permission set.",
    READ_ONLY_AUDITOR: "Read-only operational visibility and audit access.",
    APPROVAL_OPERATOR: "Review and approve persisted job actions.",
    ACCESS_MANAGER: "Manage access and request provisioning within assigned roots.",
}


@dataclass(frozen=True)
class RbacBootstrapResult:
    """Summary of records inserted by one bootstrap run."""

    permissions_created: int = 0
    roles_created: int = 0
    role_permissions_created: int = 0
    scopes_created: int = 0
    assignments_created: int = 0
    principal_created: bool = False

    @property
    def changed(self) -> bool:
        """Return whether bootstrap inserted any record."""
        return any(
            (
                self.permissions_created,
                self.roles_created,
                self.role_permissions_created,
                self.scopes_created,
                self.assignments_created,
                self.principal_created,
            )
        )


def bootstrap_rbac(
    session: Session,
    *,
    managed_roots: Sequence[str],
    bootstrap_username: str | None = None,
    bootstrap_email: str | None = None,
) -> RbacBootstrapResult:
    """Seed known administrative RBAC data without committing the transaction."""
    username = validate_optional_text(bootstrap_username, field_name="bootstrap username")
    email = validate_optional_text(bootstrap_email, field_name="bootstrap email")
    if email is not None and username is None:
        raise ValueError("bootstrap email requires bootstrap username")

    permissions, permissions_created = seed_permissions(session)
    roles, roles_created, role_permissions_created = seed_system_roles(session, permissions=permissions)
    scopes, scopes_created = seed_scopes(session, managed_roots=managed_roots)
    principal, principal_created = bootstrap_principal(session, username=username, email=email)
    assignments_created = 0
    return RbacBootstrapResult(
        permissions_created=permissions_created,
        roles_created=roles_created,
        role_permissions_created=role_permissions_created,
        scopes_created=scopes_created,
        assignments_created=assignments_created,
        principal_created=principal_created,
    )


def bootstrap_rbac_from_settings(session: Session, settings: Settings) -> RbacBootstrapResult:
    """Seed RBAC data from explicit application configuration."""
    return bootstrap_rbac(
        session,
        managed_roots=settings.managed_roots,
        bootstrap_username=settings.rbac_bootstrap_username,
        bootstrap_email=settings.rbac_bootstrap_email,
    )


def seed_permissions(session: Session) -> tuple[dict[str, AdministrativePermission], int]:
    """Create missing centralized administrative permissions."""
    repository = AdministrativePermissionRepository(session)
    permissions: dict[str, AdministrativePermission] = {}
    created = 0
    for name in sorted(p.KNOWN_PERMISSIONS):
        permission = repository.get_by_name(name)
        if permission is None:
            permission = repository.create(name=name)
            created += 1
        permissions[name] = permission
    return permissions, created


def seed_system_roles(
    session: Session,
    *,
    permissions: dict[str, AdministrativePermission],
) -> tuple[dict[str, AdministrativeRole], int, int]:
    """Create missing system roles and attach missing explicit permissions."""
    repository = AdministrativeRoleRepository(session)
    roles: dict[str, AdministrativeRole] = {}
    roles_created = 0
    role_permissions_created = 0
    for name, expected_permissions in SYSTEM_ROLE_PERMISSIONS.items():
        role = repository.get_by_name(name)
        if role is None:
            role = repository.create(
                name=name,
                description=SYSTEM_ROLE_DESCRIPTIONS[name],
                is_system_role=True,
            )
            roles_created += 1
        if not role.is_system_role:
            raise ValueError(f"Reserved system role name in use: {name}")
        attached_permission_ids = {role_permission.permission_id for role_permission in role.role_permissions}
        for permission_name in sorted(expected_permissions):
            permission = permissions[permission_name]
            if permission.id not in attached_permission_ids:
                repository.attach_permission(role, permission)
                attached_permission_ids.add(permission.id)
                role_permissions_created += 1
        roles[name] = role
    return roles, roles_created, role_permissions_created


def seed_scopes(session: Session, *, managed_roots: Sequence[str]) -> tuple[list[AdministrativeScope], int]:
    """Create missing normalized managed-root scopes."""
    repository = AdministrativeScopeRepository(session)
    scopes: list[AdministrativeScope] = []
    created = 0
    for managed_root in managed_roots:
        scope = repository.get_by_value(scope_value=managed_root)
        if scope is None:
            scope = repository.create(scope_value=managed_root)
            created += 1
        if scope not in scopes:
            scopes.append(scope)
    return scopes, created


def bootstrap_principal(
    session: Session,
    *,
    username: str | None,
    email: str | None,
) -> tuple[Principal | None, bool]:
    """Create an explicitly configured bootstrap superuser when requested."""
    if username is None:
        return None, False
    repository = PrincipalRepository(session)
    principal = repository.get_by_username(username)
    if principal is None:
        return (
            repository.create(
                principal_type=DbPrincipalType.SUPERUSER,
                username=username,
                email=email,
            ),
            True,
        )
    if principal.principal_type is DbPrincipalType.END_USER:
        raise AdministrativeRbacError("bootstrap principal username belongs to an end_user principal")
    if principal.principal_type is not DbPrincipalType.SUPERUSER:
        raise AdministrativeRbacError("bootstrap requires a dedicated superuser")
    if not principal.is_active:
        raise AdministrativeRbacError("bootstrap principal is inactive")
    return principal, False


def validate_optional_text(value: str | None, *, field_name: str) -> str | None:
    """Validate explicit bootstrap text without silently normalizing it."""
    if value is None:
        return None
    if not value or value != value.strip():
        raise ValueError(f"{field_name} must be non-empty and must not contain surrounding whitespace")
    if "\x00" in value or any(ord(character) < 32 for character in value):
        raise ValueError(f"{field_name} must not contain control characters")
    return value
