"""Tests for explicit, idempotent administrative RBAC bootstrap seeding."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.config.settings import Settings
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.models import DbPrincipalType
from sftp_access_manager.database.repositories import (
    AdministrativePermissionRepository,
    AdministrativeRoleAssignmentRepository,
    AdministrativeRoleRepository,
    AdministrativeScopeRepository,
    FolderRepository,
    PermissionGrantRepository,
    PrincipalRepository,
    RoleRepository,
    UserRepository,
)
from sftp_access_manager.rbac.authorization import AuthorizationService
from sftp_access_manager.rbac.bootstrap import (
    ACCESS_MANAGER,
    APPROVAL_OPERATOR,
    PLATFORM_ADMIN,
    READ_ONLY_AUDITOR,
    SYSTEM_ROLE_PERMISSIONS,
    bootstrap_rbac,
    bootstrap_rbac_from_settings,
)
from sftp_access_manager.rbac.permissions import JOB_APPROVE, KNOWN_PERMISSIONS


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


def test_bootstrap_creates_permissions_system_roles_and_scopes_without_principal(session: Session) -> None:
    result = bootstrap_rbac(session, managed_roots=["/sftp", "/sftp/customer-a"])

    assert {permission.name for permission in AdministrativePermissionRepository(session).list()} == KNOWN_PERMISSIONS
    assert {role.name for role in AdministrativeRoleRepository(session).list()} == {
        PLATFORM_ADMIN,
        READ_ONLY_AUDITOR,
        APPROVAL_OPERATOR,
        ACCESS_MANAGER,
    }
    assert all(role.is_system_role for role in AdministrativeRoleRepository(session).list())
    assert [scope.scope_value for scope in AdministrativeScopeRepository(session).list()] == [
        "/sftp",
        "/sftp/customer-a",
    ]
    assert PrincipalRepository(session).list() == []
    assert AdministrativeRoleAssignmentRepository(session).list() == []
    assert result.permissions_created == len(KNOWN_PERMISSIONS)
    assert result.roles_created == 4
    assert result.scopes_created == 2
    assert result.principal_created is False
    assert result.assignments_created == 0
    assert result.changed is True


def test_bootstrap_attaches_expected_explicit_permissions_to_system_roles(session: Session) -> None:
    bootstrap_rbac(session, managed_roots=["/sftp"])

    roles = AdministrativeRoleRepository(session)
    for role_name, expected_permissions in SYSTEM_ROLE_PERMISSIONS.items():
        role = roles.get_by_name(role_name)
        assert role is not None
        assert {role_permission.permission.name for role_permission in role.role_permissions} == expected_permissions


def test_bootstrap_explicit_principal_is_active_superuser_without_operational_assignments(session: Session) -> None:
    result = bootstrap_rbac(
        session,
        managed_roots=["/sftp", "/sftp/customer-a"],
        bootstrap_username="root-admin",
        bootstrap_email="root-admin@example.test",
    )

    principal = PrincipalRepository(session).get_by_username("root-admin")
    assert principal is not None
    assert principal.principal_type is DbPrincipalType.SUPERUSER
    assert principal.email == "root-admin@example.test"
    assert principal.is_active is True
    assignments = AdministrativeRoleAssignmentRepository(session).list_for_principal(principal.id, active_only=True)
    assert assignments == []
    assert result.principal_created
    assert result.assignments_created == 0


def test_bootstrap_is_idempotent_and_deduplicates_managed_roots(session: Session) -> None:
    first = bootstrap_rbac(
        session,
        managed_roots=["/sftp", "/sftp/customer-a", "/sftp/customer-a"],
        bootstrap_username="root-admin",
    )
    second = bootstrap_rbac(
        session,
        managed_roots=["/sftp", "/sftp/customer-a", "/sftp/customer-a"],
        bootstrap_username="root-admin",
    )

    assert first.changed is True
    assert second.changed is False
    assert second.permissions_created == 0
    assert second.roles_created == 0
    assert second.role_permissions_created == 0
    assert second.scopes_created == 0
    assert second.assignments_created == 0
    assert second.principal_created is False
    assert len(AdministrativePermissionRepository(session).list()) == len(KNOWN_PERMISSIONS)
    assert len(AdministrativeRoleRepository(session).list()) == 4
    assert len(AdministrativeScopeRepository(session).list()) == 2
    assert len(PrincipalRepository(session).list()) == 1
    assert len(AdministrativeRoleAssignmentRepository(session).list()) == 0


def test_bootstrap_principal_uses_normal_authorization_service_assignments(session: Session) -> None:
    bootstrap_rbac(session, managed_roots=["/sftp"], bootstrap_username="root-admin")
    principal = PrincipalRepository(session).get_by_username("root-admin")
    assert principal is not None

    decision = AuthorizationService(AdministrativeRoleAssignmentRepository(session)).can(
        principal,
        JOB_APPROVE,
        "/sftp/customer-a",
    )

    assert not decision.allowed


def test_bootstrap_from_settings_remains_explicit_and_does_not_seed_customer_state(session: Session) -> None:
    settings = Settings(
        managed_roots=["/sftp"],
        rbac_bootstrap_username="root-admin",
        rbac_bootstrap_email="root-admin@example.test",
    )

    bootstrap_rbac_from_settings(session, settings)

    assert PrincipalRepository(session).get_by_username("root-admin") is not None
    assert UserRepository(session).list() == []
    assert RoleRepository(session).list() == []
    assert FolderRepository(session).list() == []
    assert PermissionGrantRepository(session).list() == []


def test_bootstrap_email_without_username_is_rejected(session: Session) -> None:
    with pytest.raises(ValueError, match="requires bootstrap username"):
        bootstrap_rbac(session, managed_roots=["/sftp"], bootstrap_email="root-admin@example.test")

