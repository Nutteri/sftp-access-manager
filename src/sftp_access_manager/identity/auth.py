"""Password and login lifecycle. All timestamps are UTC."""
from datetime import datetime, timedelta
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
    credential.failures = 0
    credential.locked_until = None
    invalidate(db, principal)
    db.flush()


def authenticate(db: Session, username: str, password: str, plane: str) -> tuple[Principal, str] | None:
    actor = db.scalar(select(Principal).where(Principal.username == username).with_for_update())
    credential = db.get(PasswordCredential, actor.id) if actor else None
    time = now()
    locked = credential and credential.locked_until and credential.locked_until > time
    valid = not locked and matches(credential, password)
    end_user = actor and actor.principal_type == DbPrincipalType.END_USER
    if (not actor or not credential or not actor.is_active or actor.deleted_at or not valid
            or end_user != (plane == "portal") or (end_user and not db.get(EndUserRoot, actor.id))):
        if credential and not locked and not valid:
            credential.failures += 1
            if credential.failures >= 5:
                credential.locked_until = time + timedelta(minutes=15)
                credential.failures = 0
        audit(db, actor, "login", actor, "denied", plane=plane)
        db.commit()
        return None
    credential.failures = 0
    credential.locked_until = None
    actor.last_login_at = time
    token = token_urlsafe(32)
    db.execute(delete(LoginSession).where(LoginSession.idle_until <= time))
    db.add(LoginSession(digest=digest(token), principal_id=actor.id, plane=plane,
                        expires_at=time + LIFETIME, idle_until=time + IDLE))
    audit(db, actor, "login", actor, plane=plane)
    db.commit()
    return actor, token
