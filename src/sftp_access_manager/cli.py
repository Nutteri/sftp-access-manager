"""Explicit operational commands for SFTP Access Manager administration."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TextIO

from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.config.settings import Settings, get_settings
from sftp_access_manager.database.connection import build_engine_from_settings
from sftp_access_manager.database.session import build_session_factory, session_scope
from sftp_access_manager.rbac.bootstrap import RbacBootstrapResult, SYSTEM_ROLE_PERMISSIONS, bootstrap_rbac
from sftp_access_manager.rbac.permissions import KNOWN_PERMISSIONS
from sftp_access_manager.rbac.scopes import normalize_path_scope


@dataclass(frozen=True)
class RbacBootstrapCommandResult:
    """Resolved bootstrap inputs and inserted-record summary."""

    bootstrap: RbacBootstrapResult
    managed_roots: tuple[str, ...]
    bootstrap_username: str | None


def build_parser() -> argparse.ArgumentParser:
    """Build the operational command parser."""
    parser = argparse.ArgumentParser(prog="sftp-access-manager-admin")
    command_parsers = parser.add_subparsers(dest="command", required=True)
    rbac_parser = command_parsers.add_parser("rbac", help="Administrative RBAC operations.")
    rbac_commands = rbac_parser.add_subparsers(dest="rbac_command", required=True)
    bootstrap_parser = rbac_commands.add_parser("bootstrap", help="Seed administrative RBAC data.")
    bootstrap_parser.add_argument(
        "--managed-root",
        action="append",
        dest="managed_roots",
        metavar="PATH",
        help="Managed-root scope to seed. Repeat to override configured managed roots.",
    )
    bootstrap_parser.add_argument(
        "--bootstrap-username",
        help="Explicit privileged bootstrap principal username.",
    )
    bootstrap_parser.add_argument(
        "--bootstrap-email",
        help="Optional email for the explicitly configured bootstrap principal.",
    )
    bootstrap_parser.add_argument(
        "--no-bootstrap-principal",
        action="store_true",
        help="Seed roles and scopes only, ignoring configured bootstrap principal settings.",
    )
    return parser


def run(
    argv: Sequence[str] | None = None,
    *,
    settings: Settings | None = None,
    session_factory: sessionmaker[Session] | None = None,
    output: TextIO | None = None,
    error_output: TextIO | None = None,
) -> int:
    """Run one operational command and return a process exit code."""
    arguments = build_parser().parse_args(argv)
    resolved_output = output or sys.stdout
    resolved_error_output = error_output or sys.stderr
    try:
        result = execute_rbac_bootstrap(
            settings=settings or get_settings(),
            session_factory=session_factory,
            managed_roots=arguments.managed_roots,
            bootstrap_username=arguments.bootstrap_username,
            bootstrap_email=arguments.bootstrap_email,
            no_bootstrap_principal=arguments.no_bootstrap_principal,
        )
    except Exception as error:
        print(f"Administrative RBAC bootstrap failed: {error}", file=resolved_error_output)
        return 1
    print(format_rbac_bootstrap_summary(result), file=resolved_output)
    return 0


def execute_rbac_bootstrap(
    *,
    settings: Settings,
    session_factory: sessionmaker[Session] | None = None,
    managed_roots: Sequence[str] | None = None,
    bootstrap_username: str | None = None,
    bootstrap_email: str | None = None,
    no_bootstrap_principal: bool = False,
) -> RbacBootstrapCommandResult:
    """Execute explicit RBAC bootstrap in a committed-or-rolled-back transaction."""
    resolved_roots = tuple(managed_roots if managed_roots is not None else settings.managed_roots)
    resolved_username, resolved_email = resolve_bootstrap_principal(
        settings=settings,
        bootstrap_username=bootstrap_username,
        bootstrap_email=bootstrap_email,
        no_bootstrap_principal=no_bootstrap_principal,
    )
    resolved_session_factory = session_factory or build_session_factory(build_engine_from_settings(settings))
    with session_scope(resolved_session_factory) as session:
        result = bootstrap_rbac(
            session,
            managed_roots=resolved_roots,
            bootstrap_username=resolved_username,
            bootstrap_email=resolved_email,
        )
    return RbacBootstrapCommandResult(
        bootstrap=result,
        managed_roots=resolved_roots,
        bootstrap_username=resolved_username,
    )


def resolve_bootstrap_principal(
    *,
    settings: Settings,
    bootstrap_username: str | None,
    bootstrap_email: str | None,
    no_bootstrap_principal: bool,
) -> tuple[str | None, str | None]:
    """Resolve explicit CLI identity options over explicit settings."""
    if no_bootstrap_principal:
        if bootstrap_username is not None or bootstrap_email is not None:
            raise ValueError("--no-bootstrap-principal cannot be combined with bootstrap identity options")
        return None, None
    if bootstrap_username is not None:
        return bootstrap_username, bootstrap_email
    return settings.rbac_bootstrap_username, bootstrap_email or settings.rbac_bootstrap_email


def format_rbac_bootstrap_summary(result: RbacBootstrapCommandResult) -> str:
    """Format created and already-present RBAC record counts."""
    bootstrap = result.bootstrap
    scope_count = len({str(normalize_path_scope(root)) for root in result.managed_roots})
    role_permission_count = sum(len(permissions) for permissions in SYSTEM_ROLE_PERMISSIONS.values())
    assignments_expected = 0
    principal_status = "not requested"
    if result.bootstrap_username is not None:
        principal_status = "created" if bootstrap.principal_created else "already present"
    lines = [
        "Administrative RBAC bootstrap complete.",
        f"changed: {'yes' if bootstrap.changed else 'no'}",
        count_summary("permissions", len(KNOWN_PERMISSIONS), bootstrap.permissions_created),
        count_summary("system roles", len(SYSTEM_ROLE_PERMISSIONS), bootstrap.roles_created),
        count_summary("role permissions", role_permission_count, bootstrap.role_permissions_created),
        count_summary("managed-root scopes", scope_count, bootstrap.scopes_created),
        f"bootstrap principal: {principal_status}",
        count_summary("platform_admin assignments", assignments_expected, bootstrap.assignments_created),
    ]
    return "\n".join(lines)


def count_summary(label: str, expected: int, created: int) -> str:
    """Format created and already-present counts for one seeded category."""
    return f"{label}: created={created}, already_present={expected - created}"


def main(argv: Sequence[str] | None = None) -> int:
    """Run the SFTP Access Manager operational CLI."""
    return run(argv)


if __name__ == "__main__":
    raise SystemExit(main())
