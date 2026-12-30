"""Tests for the explicit administrative RBAC bootstrap command."""

from __future__ import annotations

from collections.abc import Iterator
from io import StringIO

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager import cli
from sftp_access_manager.config.settings import Settings
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import (
    AdministrativePermissionRepository,
    AdministrativeRoleAssignmentRepository,
    AdministrativeScopeRepository,
    PrincipalRepository,
)
from sftp_access_manager.rbac.bootstrap import RbacBootstrapResult
from sftp_access_manager.rbac.permissions import JOB_READ, KNOWN_PERMISSIONS


@pytest.fixture()
def session_factory() -> Iterator[sessionmaker[Session]]:
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    try:
        yield factory
    finally:
        engine.dispose()


def test_cli_runs_bootstrap_commits_and_prints_summary(session_factory: sessionmaker[Session]) -> None:
    output = StringIO()

    exit_code = cli.run(
        ["rbac", "bootstrap", "--managed-root", "/sftp"],
        settings=Settings(),
        session_factory=session_factory,
        output=output,
    )

    with session_factory() as session:
        assert {permission.name for permission in AdministrativePermissionRepository(session).list()} == KNOWN_PERMISSIONS
    assert exit_code == 0
    assert "Administrative RBAC bootstrap complete." in output.getvalue()
    assert f"permissions: created={len(KNOWN_PERMISSIONS)}, already_present=0" in output.getvalue()
    assert "bootstrap principal: not requested" in output.getvalue()


def test_cli_rolls_back_when_bootstrap_fails(
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    error_output = StringIO()

    def fail_after_insert(session: Session, **_: object) -> RbacBootstrapResult:
        AdministrativePermissionRepository(session).create(name=JOB_READ)
        raise RuntimeError("planned failure")

    monkeypatch.setattr(cli, "bootstrap_rbac", fail_after_insert)

    exit_code = cli.run(
        ["rbac", "bootstrap", "--managed-root", "/sftp"],
        settings=Settings(),
        session_factory=session_factory,
        error_output=error_output,
    )

    with session_factory() as session:
        assert AdministrativePermissionRepository(session).list() == []
    assert exit_code == 1
    assert "Administrative RBAC bootstrap failed: planned failure" in error_output.getvalue()


def test_cli_is_idempotent_across_repeated_runs(session_factory: sessionmaker[Session]) -> None:
    first_output = StringIO()
    second_output = StringIO()
    arguments = ["rbac", "bootstrap", "--managed-root", "/sftp"]

    assert cli.run(arguments, settings=Settings(), session_factory=session_factory, output=first_output) == 0
    assert cli.run(arguments, settings=Settings(), session_factory=session_factory, output=second_output) == 0

    assert "changed: yes" in first_output.getvalue()
    assert "changed: no" in second_output.getvalue()
    assert f"permissions: created=0, already_present={len(KNOWN_PERMISSIONS)}" in second_output.getvalue()


def test_cli_uses_configured_roots_and_explicit_configured_principal(session_factory: sessionmaker[Session]) -> None:
    settings = Settings(
        managed_roots=["/sftp", "/sftp/customer-a"],
        rbac_bootstrap_username="root-admin",
        rbac_bootstrap_email="root-admin@example.test",
    )

    assert cli.run(["rbac", "bootstrap"], settings=settings, session_factory=session_factory) == 0

    with session_factory() as session:
        principal = PrincipalRepository(session).get_by_username("root-admin")
        assert principal is not None
        assert principal.email == "root-admin@example.test"
        assert {scope.scope_value for scope in AdministrativeScopeRepository(session).list()} == {
            "/sftp",
            "/sftp/customer-a",
        }
        assignments = AdministrativeRoleAssignmentRepository(session).list_for_principal(principal.id)
        assert assignments == []


def test_cli_identity_option_does_not_grant_operational_access(session_factory: sessionmaker[Session]) -> None:
    assert (
        cli.run(
            ["rbac", "bootstrap", "--managed-root", "/sftp", "--bootstrap-username", "root-admin"],
            settings=Settings(),
            session_factory=session_factory,
        )
        == 0
    )

    with session_factory() as session:
        principal = PrincipalRepository(session).get_by_username("root-admin")
        assert principal is not None
        assignments = AdministrativeRoleAssignmentRepository(session).list_for_principal(principal.id)
        assert assignments == []



def test_cli_no_bootstrap_principal_ignores_configured_identity(session_factory: sessionmaker[Session]) -> None:
    settings = Settings(managed_roots=["/sftp"], rbac_bootstrap_username="root-admin")

    assert cli.run(["rbac", "bootstrap", "--no-bootstrap-principal"], settings=settings, session_factory=session_factory) == 0

    with session_factory() as session:
        assert PrincipalRepository(session).list() == []


def test_cli_rejects_conflicting_no_principal_options(session_factory: sessionmaker[Session]) -> None:
    error_output = StringIO()

    exit_code = cli.run(
        ["rbac", "bootstrap", "--no-bootstrap-principal", "--bootstrap-username", "root-admin"],
        settings=Settings(managed_roots=["/sftp"]),
        session_factory=session_factory,
        error_output=error_output,
    )

    assert exit_code == 1
    assert "cannot be combined" in error_output.getvalue()
