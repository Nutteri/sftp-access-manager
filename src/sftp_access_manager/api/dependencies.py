"""Cookie authentication and request-local customer selection."""
from collections.abc import Iterator
from secrets import compare_digest

from fastapi import Depends, HTTPException, Request
from sqlalchemy import Connection, event, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, SessionTransaction

from sftp_access_manager.database.models import (
    DbPrincipalType, EndUserRoot, LoginSession, PasswordCredential, Principal,
)
from sftp_access_manager.identity.ownership import OwnershipDenied
from sftp_access_manager.identity.reconciliation import record_denial
from sftp_access_manager.identity.auth import IDLE, digest, now
from sftp_access_manager.identity.boundary import bind_root
from sftp_access_manager.identity.provisioning import roots_for

COOKIE = "__Host-sftp-session"


def _bound_lock_wait(session: Session, transaction: SessionTransaction, connection: Connection) -> None:
    if connection.dialect.name == "postgresql" and not transaction.nested:
        # Milliseconds. Keep a stricter site limit and never change pooled session defaults.
        connection.exec_driver_sql(
            "SELECT set_config('lock_timeout', '5000ms', true) FROM pg_catalog.pg_settings "
            "WHERE name = 'lock_timeout' AND (setting = '0' OR setting::int > 5000)"
        )


def get_session(request: Request) -> Iterator[Session]:
    # FastAPI offloads synchronous generator entry and cleanup, including rollback.
    try:
        with request.app.state.session_factory() as session:
            event.listen(session, "after_begin", _bound_lock_wait)
            yield session
            if hasattr(request.state, "login"):
                session.commit()
    except OwnershipDenied as error:
        # The request session is closed and all operational writes have rolled back.
        context = session.info.get("reconciliation_audit")
        if context:
            with request.app.state.session_factory() as audit:
                event.listen(audit, "after_begin", _bound_lock_wait)
                record_denial(audit, *context)
                audit.commit()
            raise HTTPException(403, "Reconciliation ownership required") from error
        raise
    except OperationalError as error:
        if getattr(error.orig, "sqlstate", None) not in {"55P03", "40P01", "40001"}:
            raise
        raise HTTPException(
            503, "Concurrent change. Refresh and check the outcome before retrying.",
            headers={"Cache-Control": "no-store"},
        ) from error


# One cached dependency for authentication, authorization and endpoint work.
# Complete the transaction before sending the response, even on a slow client.
request_session = Depends(get_session, scope="function")


def csrf(token: str) -> str:
    return digest("csrf:" + token)


def authenticated(request: Request, session: Session = request_session) -> Principal:
    token = request.cookies.get(COOKIE, "")
    login = session.get(LoginSession, digest(token))
    time = now()
    if not login or min(login.expires_at, login.idle_until) <= time:
        raise HTTPException(401, "Sign in required")
    if (request.method != "GET" or "X-CSRF-Token" in request.headers) and not compare_digest(
        request.headers.get("X-CSRF-Token", "").encode(), csrf(token).encode()
    ):
        raise HTTPException(403, "Invalid CSRF token")
    actor = session.scalar(select(Principal).where(Principal.id == login.principal_id).with_for_update())
    session.expire(login)
    time = now()
    if (not actor or not actor.is_active or actor.deleted_at or
            not session.get(LoginSession, digest(token)) or min(login.expires_at, login.idle_until) <= time or
            (actor.principal_type == DbPrincipalType.END_USER) != (login.plane == "portal") or
            (login.plane == "portal" and not session.get(EndUserRoot, actor.id))):
        raise HTTPException(401, "Sign in required")
    credential = session.get(PasswordCredential, actor.id)
    if not credential:
        raise HTTPException(401, "Sign in required")
    request.state.login = login
    request.state.must_change = credential.must_change
    login.idle_until = min(time + IDLE, login.expires_at)
    session.flush()
    return actor


def superuser(request: Request, actor: Principal = Depends(authenticated)) -> Principal:
    if request.state.must_change or actor.principal_type != DbPrincipalType.SUPERUSER:
        raise HTTPException(403, "Superuser required")
    return actor


def get_current_principal(request: Request, actor: Principal = Depends(authenticated),
                          session: Session = request_session) -> Principal:
    if request.state.must_change or actor.principal_type != DbPrincipalType.ADMINISTRATIVE_USER:
        raise HTTPException(403, "Scoped administrator required")
    roots = roots_for(session, actor)
    selected = request.headers.get("X-SFTP-Root")
    root = next((r for r in roots if r.id == selected), None)
    if not selected and len(roots) == 1:
        root = roots[0]
    if not root:
        raise HTTPException(403, "Select an assigned root")
    bind_root(session, root)
    if request.method in {"POST", "PUT", "DELETE", "PATCH"}:
        from sftp_access_manager.core.review_authority import capture
        from sftp_access_manager.identity.ownership import bind_ownership
        from sftp_access_manager.core.audit_snapshot import capture_changes
        capture(session, actor)
        capture_changes(session, actor)
        if request.scope["route"].name == "create_user_workflow_reconcile_job":
            session.info["reconciliation_audit"] = (root.id, actor.username, actor.id, "user_reconcile", 1)
        bind_ownership(session, actor, request.headers.get("X-SFTP-Team"), request.path_params,
                       request.url.path.endswith(("/jobs/plan", "/jobs/preview-apply")))
    return actor
