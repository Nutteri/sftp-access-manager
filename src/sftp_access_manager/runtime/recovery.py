"""Check a protected withdrawal register against quarantined desired state. Never reopen services."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import sys
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from sftp_access_manager.database.connection import build_engine_from_settings, validate_database_startup
from sftp_access_manager.database.models import (
    AdministratorRoot, EndUserRoot, Entitlement, InboundAuthorizedKey, Job, JobAction,
    ManagedSftpRoot, PermissionGrant, Principal, User,
)
from sftp_access_manager.database.models.ssh_key import PortalCredential
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.runtime.acceptance import secure_input
from sftp_access_manager.runtime.install_plan import ETC, Site
from sftp_access_manager.runtime.profiles import DatabaseProfile, WorkerProfile


class Withdrawal(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    sequence: int = Field(gt=0)
    root_id: str = Field(min_length=1, max_length=64)
    kind: Literal["generated", "imported", "entitlement", "grant", "authority", "target", "job"]
    resource_id: str = Field(min_length=1, max_length=64)
    evidence_id: UUID


class Register(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    backup_id: UUID
    entries: list[Withdrawal]

    def validate_range(self, backup: UUID, start: int, through: int) -> None:
        if (self.backup_id != backup or start < 0 or through - start != len(self.entries)
                or any(row.sequence != i for i, row in enumerate(self.entries, start + 1))
                or len({row.evidence_id for row in self.entries}) != len(self.entries)):
            raise ValueError("Unverified withdrawal range")


def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Ambiguous recovery record")
    return result


def read_register(raw: bytes, digest: str, backup: UUID, start: int, through: int) -> Register:
    if sha256(raw).hexdigest() != digest:
        raise ValueError("Register digest mismatch")
    json.loads(raw, object_pairs_hook=unique_fields)
    record = Register.model_validate_json(raw)
    record.validate_range(backup, start, through)
    return record


def check_close(loss: datetime, closed_at: datetime, now: datetime) -> None:
    if any(t.utcoffset() is None for t in (loss, closed_at, now)) or not loss <= closed_at <= now:
        raise ValueError("Missing or stale closing boundary")


def contained(db: Session, entry: Withdrawal) -> bool:
    if entry.root_id != db.info["root_id"]:
        return False
    key = entry.resource_id
    if entry.kind in ("generated", "imported"):
        credential = db.get(PortalCredential, key)
        public = db.get(InboundAuthorizedKey, key)
        return bool(credential and public and credential.root_id == entry.root_id
                    and credential.origin == entry.kind and credential.revoked_at and not public.enabled)
    if entry.kind == "authority":
        # A partial downgrade needs separate review. Keep the principal disabled until then.
        actor = db.get(Principal, key)
        if not actor or actor.is_active:
            return False
        link = db.get(EndUserRoot, key)
        return bool((link and link.root_id == entry.root_id)
                    or db.get(AdministratorRoot, (key, entry.root_id)))
    if entry.kind == "grant":
        grant = db.get(PermissionGrant, key)
        return bool(grant and grant.root_id == entry.root_id and not grant.enabled)
    if entry.kind == "entitlement":
        link = db.get(Entitlement, key)
        return bool(link and link.root_id == entry.root_id and link.disabled_at)
    if entry.kind == "target":
        target = db.get(User, key)
        return bool(target and target.root_id == entry.root_id and not target.access_enabled)
    job = db.get(Job, key)
    if not job or job.root_id != entry.root_id or job.status not in {"cancelled", "rejected", "retired"}:
        return False
    actions = list(db.scalars(select(JobAction).where(JobAction.job_id == key)))
    return bool(actions) and all(
        a.lifecycle_closed and not a.approved and not a.execution_attempts and a.applied_at is None
        and a.apply_status in {"cancelled", "rejected", "retired"} for a in actions
    )


def verify(register: Register) -> list[int]:
    site = Site.model_validate_json(secure_input(ETC + "/site.json"))
    profile = WorkerProfile.model_validate_json(secure_input(ETC + "/worker/profile.json"))
    if any(getattr(profile, k) != getattr(site, k) for k in DatabaseProfile.model_fields):
        raise ValueError("Database mismatch")
    settings = profile.settings(SecretStr(secure_input(ETC + "/worker/database-password")))
    engine = build_engine_from_settings(settings)
    pending = {entry.sequence for entry in register.entries}
    try:
        validate_database_startup(engine, settings)
        for path in site.roots:
            with Session(engine) as db:
                db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
                if set(db.scalars(select(ManagedSftpRoot.path))) != set(site.roots):
                    raise ValueError("Root mismatch")
                bind_worker(db, path)
                for entry in register.entries:
                    if contained(db, entry):
                        pending.discard(entry.sequence)
    finally:
        engine.dispose()
    return sorted(pending)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", required=True, type=UUID)
    parser.add_argument("--start", required=True, type=int)
    parser.add_argument("--through", required=True, type=int)
    parser.add_argument("--register-sha256", required=True)
    parser.add_argument("--loss", required=True, type=datetime.fromisoformat)
    parser.add_argument("--closed-at", required=True, type=datetime.fromisoformat)
    args = parser.parse_args()
    try:
        check_close(args.loss, args.closed_at, datetime.now(timezone.utc))
        register = read_register(sys.stdin.buffer.read(), args.register_sha256, args.backup,
                                 args.start, args.through)
        pending = verify(register)
    except Exception:
        print('{"state":"hold","register_verified":false}')
        return 2
    print(json.dumps({"state": "hold" if pending else "requires_reservation_review", "pending_sequences": pending}))
    return 1 if pending else 0


if __name__ == "__main__":
    raise SystemExit(main())
