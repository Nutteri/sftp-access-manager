"""Bounded per-credential admission state. Callers hold the principal lock for mutations."""
from datetime import datetime, timedelta
from hashlib import sha256
from hmac import new
from ipaddress import IPv6Address, ip_address
from secrets import token_hex
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy import select, cast, Text
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.database.models import AuditEvent, PasswordCredential
from sftp_access_manager.database.models.identity import LoginDenials

WINDOW = timedelta(minutes=15)
LEASE = timedelta(seconds=30)
ACCOUNT_LIMIT = 20


def canonical_source(address: str) -> str:
    try:
        ip = ip_address(address.split("%", 1)[0])
    except ValueError:
        # Non-IP transports share one conservative bucket.
        return "local"
    if isinstance(ip, IPv6Address) and ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return str(ip)


class Source(BaseModel):
    failures: list[datetime] = Field(default_factory=list)
    until: datetime | None = None


class Guard(BaseModel):
    key: str = Field(default_factory=lambda: token_hex(32))
    sources: dict[str, Source] = Field(default_factory=dict)
    failures: list[datetime] = Field(default_factory=list)
    limited_until: datetime | None = None
    next_check: datetime | None = None
    ticket: str | None = None
    lease: datetime | None = None

    def source_key(self, plane: str, address: str) -> str:
        value = plane + "/" + canonical_source(address)
        return new(bytes.fromhex(self.key), value.encode(), sha256).hexdigest()

    def expire(self, at: datetime) -> None:
        cutoff = at - WINDOW
        self.failures = [t for t in self.failures if t > cutoff]
        for key, source in list(self.sources.items()):
            if not source.failures or source.failures[-1] <= cutoff:
                del self.sources[key]
        if self.limited_until and self.limited_until <= at:
            self.limited_until = self.next_check = None
            # A restricted probe cannot immediately re-arm the shared guard.
            # Keep independent source cooldowns and any live verification lease.
            self.failures.clear()
        if self.lease and self.lease <= at:
            self.ticket = self.lease = None

    def reserve(self, key: str, at: datetime) -> bool:
        self.expire(at)
        until = self.sources.get(key, Source()).until
        if self.ticket or (until and until > at) or (self.next_check and self.next_check > at):
            return False
        self.ticket = token_hex(16)
        self.lease = at + LEASE
        if self.limited_until:
            self.next_check = at + timedelta(minutes=1)
        return True

    def failure(self, key: str, at: datetime) -> list[str]:
        self.expire(at)
        self.ticket = self.lease = None
        self.failures = (self.failures + [at])[-ACCOUNT_LIMIT:]
        source = self.sources.setdefault(key, Source())
        source.failures = (source.failures + [at])[-16:]
        count = len(source.failures)
        delay = 900 if count >= 16 else 300 if count >= 11 else 60 if count >= 8 else 15 if count >= 5 else 0
        events = []
        if delay:
            source.until = at + timedelta(seconds=delay)
            events.append("source")
        if self.limited_until or len(self.failures) >= ACCOUNT_LIMIT:
            if not self.limited_until:
                events.append("account")
                self.limited_until = at + WINDOW
            self.next_check = at + timedelta(minutes=1)
        return events


def restrictions(credential: PasswordCredential | None, at: datetime) -> dict[str, str]:
    if not credential:
        return {}
    guard = Guard.model_validate(credential.login_guard or {})
    guard.expire(at)
    result = {}
    for kind, until in (("source", max((s.until for s in guard.sources.values() if s.until), default=None)),
                        ("account", guard.limited_until), ("legacy", credential.locked_until)):
        if until and until > at:
            result[kind] = until.isoformat() + "Z"
    return result


def totals(row: LoginDenials) -> dict[str, object]:
    return dict(plane=row.plane, first_at=row.first_at.isoformat() + "Z", last_at=row.last_at.isoformat() + "Z",
                invalid=row.invalid, restricted=row.restricted, capacity=row.capacity,
                total=row.invalid + row.restricted + row.capacity)


def close_window(db: Session, row: LoginDenials, at: datetime) -> None:
    if row.invalid or row.restricted or row.capacity:
        db.add(AuditEvent(actor="anonymous", action="login_denials", target_type="authentication",
                          result="denied", details=totals(row)))
    row.first_at = row.last_at = at
    row.invalid = row.restricted = row.capacity = 0


def cleanup(factory: sessionmaker[Session], at: datetime) -> None:
    """Short, independent transactions. Never wait for an in-progress credential update."""
    with factory.begin() as db:
        for row in db.scalars(select(LoginDenials).where(LoginDenials.first_at <= at - WINDOW,
                LoginDenials.invalid + LoginDenials.restricted + LoginDenials.capacity > 0)
                .order_by(LoginDenials.plane).with_for_update(skip_locked=True)):
            close_window(db, row, at)
    with factory.begin() as db:
        expired = select(PasswordCredential).where(PasswordCredential.updated_at <= at - WINDOW,
            cast(PasswordCredential.login_guard, Text) != "{}").order_by(
            PasswordCredential.updated_at).limit(256).with_for_update(skip_locked=True)
        for credential in db.scalars(expired):
            guard = Guard.model_validate(credential.login_guard)
            guard.expire(at)
            if not guard.ticket and not guard.sources and not guard.limited_until:
                credential.login_guard = {}


async def maintain(factory: sessionmaker[Session]) -> None:
    import asyncio
    import logging
    from sftp_access_manager.identity.auth import now
    while True:
        try:
            await asyncio.to_thread(cleanup, factory, now())
        except Exception as exc:
            logging.getLogger(__name__).error("Login maintenance failed (%s)", type(exc).__name__)
        await asyncio.sleep(60)


def denied(db: Session, plane: str, reason: Literal["invalid", "restricted", "capacity"], at: datetime) -> None:
    """Serialize a short counter update per plane. Never key anonymous records by client input."""
    if plane not in ("portal", "management"):
        raise ValueError("Invalid plane")
    insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    db.execute(insert(LoginDenials).values(plane=plane, first_at=at, last_at=at,
        invalid=0, restricted=0, capacity=0).on_conflict_do_nothing(index_elements=["plane"]))
    row = db.get(LoginDenials, plane, with_for_update=True, populate_existing=True)
    assert row is not None
    if at >= row.first_at + WINDOW or not (row.invalid or row.restricted or row.capacity):
        close_window(db, row, at)
    row.first_at = min(row.first_at, at)
    row.last_at = max(row.last_at, at)
    setattr(row, reason, getattr(row, reason) + 1)
    db.commit()
