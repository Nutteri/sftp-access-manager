"""Tests for the administrative RBAC AuthorizationService."""

from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.database.base import Base
from sftp_access_manager.database.models import Principal
from sftp_access_manager.database.repositories import (
    AdministrativePermissionRepository,
    AdministrativeRoleAssignmentRepository,
    AdministrativeRoleRepository,
    AdministrativeScopeRepository,
    PrincipalRepository,
)
from sftp_access_manager.rbac.authorization import AuthorizationService
from sftp_access_manager.rbac.errors import AuthorizationDenied
from sftp_access_manager.rbac.permissions import AUDIT_READ, JOB_APPROVE, JOB_READ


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


def authorization_service(session: Session) -> AuthorizationService:
    return AuthorizationService(AdministrativeRoleAssignmentRepository(session))


def create_authorized_principal(
    session: Session,
    *,
    username: str = "alice",
    permission: str = JOB_APPROVE,
    assigned_scope: str = "/managed/customer-a",
    role_name: str = "approval_operator",
    principal_type: str = "administrative_user",
    role_active: bool = True,
    assignment_active: bool = True,
) -> Principal:
    principal = PrincipalRepository(session).create(principal_type=principal_type, username=username)
    role = AdministrativeRoleRepository(session).create(name=role_name, is_active=role_active)
    permission_row = AdministrativePermissionRepository(session).create(name=permission)
    AdministrativeRoleRepository(session).attach_permission(role, permission_row)
    scope = AdministrativeScopeRepository(session).create(scope_value=assigned_scope)
    AdministrativeRoleAssignmentRepository(session).create(
        principal=principal,
        role=role,
        scope=scope,
        is_active=assignment_active,
    )
    return principal


def test_administrative_user_with_role_permission_and_scope_is_allowed(session: Session) -> None:
    principal = create_authorized_principal(session)

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-a")

    assert decision.allowed is True
    assert decision.matched_role_id is not None
    assert decision.matched_scope == "/managed/customer-a"
    assert "approval_operator" in decision.reason


def test_parent_assignment_scope_allows_child_scope(session: Session) -> None:
    principal = create_authorized_principal(session, assigned_scope="/managed/customer-a")

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-a/inbound")

    assert decision.allowed is True
    assert decision.matched_scope == "/managed/customer-a"


def test_multiple_assignments_allow_when_any_assignment_matches(session: Session) -> None:
    principal = PrincipalRepository(session).create(principal_type="administrative_user", username="alice")
    roles = AdministrativeRoleRepository(session)
    permissions = AdministrativePermissionRepository(session)
    scopes = AdministrativeScopeRepository(session)
    assignments = AdministrativeRoleAssignmentRepository(session)
    wrong_role = roles.create(name="auditor")
    right_role = roles.create(name="approval_operator")
    roles.attach_permission(wrong_role, permissions.create(name=AUDIT_READ))
    roles.attach_permission(right_role, permissions.create(name=JOB_APPROVE))
    assignments.create(principal=principal, role=wrong_role, scope=scopes.create(scope_value="/managed/customer-a"))
    assignments.create(principal=principal, role=right_role, scope=scopes.create(scope_value="/managed/customer-b"))

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-b/inbound")

    assert decision.allowed is True
    assert decision.matched_scope == "/managed/customer-b"
    assert decision.matched_role_id == right_role.id


def test_unknown_permission_is_denied(session: Session) -> None:
    principal = create_authorized_principal(session)

    decision = authorization_service(session).can(principal, "admin.all", "/managed/customer-a")

    assert decision.allowed is False
    assert "unknown permission" in decision.reason


def test_inactive_principal_is_denied(session: Session) -> None:
    principal = create_authorized_principal(session)
    PrincipalRepository(session).disable(principal)

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-a")

    assert decision.allowed is False
    assert "inactive" in decision.reason


def test_end_user_principal_is_denied_administrative_authorization(session: Session) -> None:
    principal = PrincipalRepository(session).create(principal_type="end_user", username="sftp_vendor_1")

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-a")

    assert decision.allowed is False
    assert "end_user" in decision.reason


def test_missing_assignment_is_denied(session: Session) -> None:
    principal = PrincipalRepository(session).create(principal_type="administrative_user", username="alice")

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-a")

    assert decision.allowed is False
    assert "no active administrative role assignment" in decision.reason


def test_revoked_assignment_is_denied(session: Session) -> None:
    principal = create_authorized_principal(session)
    assignment = AdministrativeRoleAssignmentRepository(session).list_for_principal(principal.id)[0]
    AdministrativeRoleAssignmentRepository(session).revoke(assignment)

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-a")

    assert decision.allowed is False
    assert "no active administrative role assignment" in decision.reason


def test_inactive_assignment_is_denied(session: Session) -> None:
    principal = create_authorized_principal(session, assignment_active=False)

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-a")

    assert decision.allowed is False
    assert "no active administrative role assignment" in decision.reason


def test_inactive_role_is_denied(session: Session) -> None:
    principal = create_authorized_principal(session, role_active=False)

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-a")

    assert decision.allowed is False
    assert "no active administrative role assignment" in decision.reason


def test_permission_absent_from_role_is_denied(session: Session) -> None:
    principal = create_authorized_principal(session, permission=JOB_READ)

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-a")

    assert decision.allowed is False
    assert "no active administrative role assignment" in decision.reason


def test_scope_outside_assignment_is_denied(session: Session) -> None:
    principal = create_authorized_principal(session, assigned_scope="/managed/customer-a")

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-b")

    assert decision.allowed is False
    assert "no active administrative role assignment" in decision.reason


def test_sibling_prefix_scope_is_denied(session: Session) -> None:
    principal = create_authorized_principal(session, assigned_scope="/managed/customer-a")

    decision = authorization_service(session).can(principal, JOB_APPROVE, "/managed/customer-ab")

    assert decision.allowed is False
    assert "no active administrative role assignment" in decision.reason


def test_invalid_requested_scope_is_denied(session: Session) -> None:
    principal = create_authorized_principal(session)

    decision = authorization_service(session).can(principal, JOB_APPROVE, "managed/customer-a")

    assert decision.allowed is False
    assert "absolute" in decision.reason


def test_require_returns_when_authorized(session: Session) -> None:
    principal = create_authorized_principal(session)

    authorization_service(session).require(principal, JOB_APPROVE, "/managed/customer-a")


def test_require_raises_when_denied(session: Session) -> None:
    principal = PrincipalRepository(session).create(principal_type="administrative_user", username="alice")

    with pytest.raises(AuthorizationDenied, match="no active administrative role assignment"):
        authorization_service(session).require(principal, JOB_APPROVE, "/managed/customer-a")


def test_superuser_uses_normal_role_assignment_path(session: Session) -> None:
    superuser = create_authorized_principal(
        session,
        username="root-admin",
        principal_type="superuser",
        role_name="platform_superuser",
        assigned_scope="/managed",
    )
    assert not authorization_service(session).can(superuser, JOB_APPROVE, "/managed/customer-a").allowed
