"""Tests for administrative RBAC persistence."""

from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.database.base import Base
from sftp_access_manager.database.models import DbAdministrativeScopeType, DbPrincipalType
from sftp_access_manager.database.repositories import (
    AdministrativePermissionRepository,
    AdministrativeRbacError,
    AdministrativeRoleAssignmentRepository,
    AdministrativeRoleRepository,
    AdministrativeScopeRepository,
    PermissionGrantRepository,
    PrincipalRepository,
    RoleRepository,
    UserRepository,
)
from sftp_access_manager.rbac import permissions


@pytest.fixture()
def session() -> Iterator[Session]:
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    db_session = factory()
    try:
        yield db_session
    finally:
        db_session.close()
        engine.dispose()


def test_can_create_principal_types(session: Session) -> None:
    principals = PrincipalRepository(session)

    superuser = principals.create(principal_type=DbPrincipalType.SUPERUSER, username="root-admin")
    admin = principals.create(principal_type=DbPrincipalType.ADMINISTRATIVE_USER, username="alice")
    end_user = principals.create(principal_type=DbPrincipalType.END_USER, username="sftp_vendor_1")

    assert superuser.principal_type is DbPrincipalType.SUPERUSER
    assert admin.principal_type is DbPrincipalType.ADMINISTRATIVE_USER
    assert end_user.principal_type is DbPrincipalType.END_USER
    assert principals.get(admin.id) == admin
    assert principals.get_by_username("alice") == admin
    assert [principal.username for principal in principals.list()] == ["alice", "root-admin", "sftp_vendor_1"]


def test_can_create_role_permission_scope_and_assignment(session: Session) -> None:
    principals = PrincipalRepository(session)
    roles = AdministrativeRoleRepository(session)
    permissions_repo = AdministrativePermissionRepository(session)
    scopes = AdministrativeScopeRepository(session)
    assignments = AdministrativeRoleAssignmentRepository(session)

    superuser = principals.create(principal_type="superuser", username="root-admin")
    admin = principals.create(principal_type="administrative_user", username="alice")
    role = roles.create(name="approval_operator", description="Can approve reviewed actions")
    permission = permissions_repo.create(name=permissions.JOB_APPROVE, description="Approve job actions")
    role_permission = roles.attach_permission(role, permission)
    scope = scopes.create(scope_value="/sftp/customer-a", description="Customer A")
    assignment = assignments.create(
        principal=admin,
        role=role,
        scope=scope,
        assigned_by_principal=superuser,
    )

    assert role.is_active is True
    assert role_permission.role == role
    assert role_permission.permission == permission
    assert scope.scope_type is DbAdministrativeScopeType.MANAGED_ROOT_PATH
    assert scope.scope_value == "/sftp/customer-a"
    assert assignment.principal == admin
    assert assignment.role == role
    assert assignment.scope == scope
    assert assignment.assigned_by_principal == superuser
    assert assignment.is_active is True
    assert assignments.list_for_principal(admin.id, active_only=True) == [assignment]


def test_repositories_get_and_list_admin_rbac_records(session: Session) -> None:
    principals = PrincipalRepository(session)
    roles = AdministrativeRoleRepository(session)
    permissions_repo = AdministrativePermissionRepository(session)
    scopes = AdministrativeScopeRepository(session)

    principal = principals.create(principal_type="administrative_user", username="alice")
    role = roles.create(name="read_only_auditor")
    permission = permissions_repo.create(name=permissions.AUDIT_READ)
    scope = scopes.create(scope_value="/sftp/customer-a")

    assert principals.get(principal.id) == principal
    assert roles.get(role.id) == role
    assert roles.get_by_name("read_only_auditor") == role
    assert permissions_repo.get(permission.id) == permission
    assert permissions_repo.get_by_name(permissions.AUDIT_READ) == permission
    assert scopes.get(scope.id) == scope
    assert scopes.get_by_value(scope_value="/sftp/customer-a") == scope
    assert principals.list() == [principal]
    assert roles.list() == [role]
    assert permissions_repo.list() == [permission]
    assert scopes.list() == [scope]


def test_unknown_permission_is_rejected(session: Session) -> None:
    with pytest.raises(AdministrativeRbacError, match="unknown"):
        AdministrativePermissionRepository(session).create(name="admin.all")


def test_duplicate_role_permission_is_prevented(session: Session) -> None:
    roles = AdministrativeRoleRepository(session)
    permissions_repo = AdministrativePermissionRepository(session)
    role = roles.create(name="approval_operator")
    permission = permissions_repo.create(name=permissions.JOB_APPROVE)
    roles.attach_permission(role, permission)

    with pytest.raises(AdministrativeRbacError, match="already exists"):
        roles.attach_permission(role, permission)


def test_end_user_cannot_receive_administrative_role_assignment(session: Session) -> None:
    end_user = PrincipalRepository(session).create(principal_type="end_user", username="sftp_vendor_1")
    role = AdministrativeRoleRepository(session).create(name="approval_operator")
    scope = AdministrativeScopeRepository(session).create(scope_value="/sftp/customer-a")

    with pytest.raises(AdministrativeRbacError, match="end_user"):
        AdministrativeRoleAssignmentRepository(session).create(principal=end_user, role=role, scope=scope)


def test_duplicate_active_assignment_is_prevented_and_revoked_assignment_is_represented(
    session: Session,
) -> None:
    principal = PrincipalRepository(session).create(principal_type="administrative_user", username="alice")
    role = AdministrativeRoleRepository(session).create(name="approval_operator")
    scope = AdministrativeScopeRepository(session).create(scope_value="/sftp/customer-a")
    assignments = AdministrativeRoleAssignmentRepository(session)
    first = assignments.create(principal=principal, role=role, scope=scope)

    with pytest.raises(AdministrativeRbacError, match="already exists"):
        assignments.create(principal=principal, role=role, scope=scope)

    assignments.revoke(first)
    second = assignments.create(principal=principal, role=role, scope=scope)

    assert first.is_active is False
    assert first.revoked_at is not None
    assert second.is_active is True
    assert assignments.list_for_principal(principal.id, active_only=True) == [second]
    assert assignments.list_for_principal(principal.id, active_only=False) == [first, second]


def test_principal_disable_marks_disabled_at(session: Session) -> None:
    principal = PrincipalRepository(session).create(principal_type="administrative_user", username="alice")

    PrincipalRepository(session).disable(principal)

    assert principal.is_active is False
    assert principal.disabled_at is not None


def test_existing_sftp_desired_state_role_remains_separate(session: Session) -> None:
    users = UserRepository(session)
    roles = RoleRepository(session)
    grants = PermissionGrantRepository(session)
    user = users.create(username="sftp_vendor_1")
    role = roles.create(name="customer_a_upload", linux_group="sftp_customer_a_upload")
    users.add_role(user, role)

    assert role.__tablename__ == "roles"
    assert role.linux_group == "sftp_customer_a_upload"
    assert user.roles == [role]
    assert grants.list() == []
    assert AdministrativeRoleRepository(session).list() == []
