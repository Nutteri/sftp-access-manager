"""Password and login lifecycle. All timestamps are UTC."""
from datetime import datetime, timedelta
from threading import BoundedSemaphore

from sftp_access_manager.identity.protection import Guard, denied
from hashlib import pbkdf2_hmac, sha256
from secrets import compare_digest, token_hex, token_urlsafe

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from sftp_access_manager.database.base import utc_now
from sftp_access_manager.database.models import (
    AuditEvent, DbPrincipalType, EndUserRoot, LoginSession, PasswordCredential, Principal,
)

IDLE = timedelta(minutes=30)
LIFETIME = timedelta(hours=8)
ROUNDS = 600_000


def now() -> datetime:
    return utc_now().replace(tzinfo=None)


def digest(value: str) -> str:
    return sha256(value.encode()).hexdigest()


def audit(db: Session, actor: Principal | None, action: str, target: Principal | None,
          result: str = "success", **details: object) -> None:
    db.add(AuditEvent(actor=actor.username if actor else "anonymous", action=action,
                      target_type="principal", target_id=target.id if target else None,
                      result=result, details=details))


def derive(password: str, salt: str) -> str:
    return pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ROUNDS).hex()


def matches(credential: PasswordCredential | None, password: str) -> bool:
    salt, _, expected = credential.verifier.partition("$") if credential else ("00" * 16, "", "0" * 64)
    return compare_digest(derive(password, salt), expected) and credential is not None


def invalidate(db: Session, principal: Principal) -> None:
    db.execute(delete(LoginSession).where(LoginSession.principal_id == principal.id))


def set_password(db: Session, principal: Principal, password: str, *, temporary: bool) -> None:
    if not 15 <= len(password) <= 256 or not password.strip() or password.casefold() == principal.username.casefold():
        raise ValueError("Choose a password of 15 to 256 characters different from your username")
    credential = db.get(PasswordCredential, principal.id)
    if credential is None:
        credential = PasswordCredential(principal_id=principal.id)
        db.add(credential)
    elif matches(credential, password):
        raise ValueError("Choose a different password")
    salt = token_hex(16)
    credential.verifier = salt + "$" + derive(password, salt)
    credential.must_change = temporary
    credential.login_guard = {}
    credential.failures = 0
    credential.locked_until = None
    invalidate(db, principal)
    db.flush()


# Bound expensive work within the single API process. No waiting thread queue.
VERIFY = BoundedSemaphore(4)
ANONYMOUS = BoundedSemaphore(2)


def reset_login(db: Session, actor: Principal | None, target: Principal, reason: str) -> None:
    if (actor and actor.id == target.id) or not reason.strip() or len(reason) > 512:
        raise ValueError("A different operator and a reason are required")
    credential = db.get(PasswordCredential, target.id, populate_existing=True, with_for_update=True)
    if not credential:
        raise ValueError("Account credentials unavailable")
    credential.login_guard = {}
    credential.locked_until = None
    credential.failures = 0
    audit(db, actor, "login_restrictions_reset", target, reason=reason.strip(), local=actor is None)


def eligible(db: Session, actor: Principal | None, plane: str) -> bool:
    if not actor or not actor.is_active or actor.deleted_at:
        return False
    if actor.principal_type == DbPrincipalType.END_USER:
        return plane == "portal" and db.get(EndUserRoot, actor.id, populate_existing=True) is not None
    return plane == "management"


def authenticate(db: Session, username: str, password: str, plane: str,
                 source: str = "local") -> tuple[Principal, str] | None:
    if plane not in ("portal", "management"):
        return None
    if not VERIFY.acquire(blocking=False):
        denied(db, plane, "capacity", now())
        return None
    try:
        actor = db.scalar(select(Principal).where(Principal.username == (username if "\x00" not in username else "")).with_for_update()
                          .execution_options(populate_existing=True))
        credential = (db.get(PasswordCredential, actor.id, populate_existing=True)
                      if actor and eligible(db, actor, plane) else None)
        if not actor or not credential:
            db.commit()
            if not ANONYMOUS.acquire(blocking=False):
                denied(db, plane, "capacity", now())
                return None
            try:
                matches(None, password)
            finally:
                ANONYMOUS.release()
            denied(db, plane, "invalid", now())
            return None
        at = now()
        guard = Guard.model_validate(credential.login_guard or {})
        key = guard.source_key(plane, source)
        if (credential.locked_until and credential.locked_until > at) or not guard.reserve(key, at):
            denied(db, plane, "restricted", at)
            return None
        identifier, verifier, ticket = actor.id, credential.verifier, guard.ticket
        credential.login_guard = guard.model_dump(mode="json")
        db.commit()
        # A detached snapshot keeps verification free of lazy loads and database locks.
        valid = matches(PasswordCredential(verifier=verifier), password)
    finally:
        VERIFY.release()

    actor = db.get(Principal, identifier, with_for_update=True, populate_existing=True)
    credential = db.get(PasswordCredential, identifier, populate_existing=True)
    at = now()
    if (not actor or not eligible(db, actor, plane) or actor.username != username or not credential
            or credential.verifier != verifier):
        denied(db, plane, "invalid", at)
        return None
    guard = Guard.model_validate(credential.login_guard)
    if not ticket or guard.ticket != ticket or not guard.lease or guard.lease <= at:
        denied(db, plane, "restricted", at)
        return None
    if not valid:
        guard.expire(at)
        if not guard.failures:
            audit(db, actor, "login", actor, "denied", plane=plane, first_in_window=True)
        for scope in guard.failure(key, at):
            audit(db, actor, "login_restriction_started", actor, "denied", plane=plane, scope=scope)
        credential.login_guard = guard.model_dump(mode="json")
        denied(db, plane, "invalid", at)
        return None
    credential.login_guard = {}
    credential.failures = 0
    credential.locked_until = None
    actor.last_login_at = at
    token = token_urlsafe(32)
    db.execute(delete(LoginSession).where(LoginSession.idle_until <= at))
    db.add(LoginSession(digest=digest(token), principal_id=actor.id, plane=plane,
                        expires_at=at + LIFETIME, idle_until=at + IDLE))
    audit(db, actor, "login", actor, plane=plane)
    db.commit()
    return actor, token
