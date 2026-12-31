"""Root-scoped operational signals. No host calls, claim material or customer identifiers."""
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import Entitlement, Job, JobAction, PermissionGrant, WorkerSlot
from sftp_access_manager.database.models.ssh_key import PortalCredential
from sftp_access_manager.runtime.release_evidence import phase_healthy
from sftp_access_manager.runtime.scheduler import scheduled_phases

REMOVALS = ("terminate_sftp_sessions", "verify_grant_access", "remove_authorized_key", "remove_acl", "remove_default_acl", "remove_user_from_group", "disable_user")


def utc(value: datetime) -> datetime:
    return value.astimezone(UTC).replace(tzinfo=None) if value.tzinfo else value


@dataclass(frozen=True)
class RootStatus:
    worker_ok: bool
    heartbeat_seconds: int | None
    phases: dict[str, bool]
    oldest_removal_seconds: int | None
    overdue: bool
    failed_removal: bool

    @property
    def healthy(self) -> bool:
        return self.worker_ok and all(self.phases.values()) and not self.overdue and not self.failed_removal


def observe(db: Session, now: datetime, poll_seconds: int) -> RootStatus:
    root = db.info["root_id"]
    now = utc(now)
    row = db.execute(select(WorkerSlot.heartbeat_at, WorkerSlot.state).where(WorkerSlot.root_id == root)).one_or_none()
    age = (now - utc(row.heartbeat_at)).total_seconds() if row else None
    worker_ok = bool(row and row.state in {"idle", "claimed", "host_pending", "host_started", "applied", "withdrawn"}
                     and age is not None and 0 <= age <= max(60, poll_seconds * 3))
    phases = {p: phase_healthy(db, p, now, signoff=False) for p in scheduled_phases(True)}
    outstanding: list[tuple[datetime, int]] = []
    failed = False
    # Include due work even before the scheduler creates a job. Do not reset the clock on retry.
    for due in (select(Entitlement.expires_at).where(Entitlement.root_id == root,
                Entitlement.disabled_at.is_(None), Entitlement.deleted_at.is_(None), Entitlement.expires_at <= now),
                select(PermissionGrant.expires_at).where(PermissionGrant.root_id == root,
                PermissionGrant.enabled.is_(True), PermissionGrant.expires_at <= now.replace(tzinfo=UTC))):
        outstanding.extend((utc(t), 600) for t in db.scalars(due) if t)
    for item, job in db.execute(select(PortalCredential, Job).outerjoin(Job, Job.id == PortalCredential.removal_job_id)
            .where(PortalCredential.root_id == root, (PortalCredential.expires_at <= now)
                   | PortalCredential.revoked_at.is_not(None))):
        if not item.revoked_at:
            if utc(item.expires_at) <= now:
                outstanding.append((utc(item.expires_at), 600))
            continue
        if job and job.status == "succeeded" and not job.dry_run:
            continue
        if not job or job.dry_run or job.status not in {"pending", "running"}:
            failed = True
        personal = bool(job and job.payload.get("personal_removal"))
        outstanding.append((utc(item.revoked_at), 60 if personal else 600))
        if utc(item.expires_at) <= now:
            outstanding.append((utc(item.expires_at), 600))
    for job, status in db.execute(select(Job, JobAction.apply_status).join(JobAction, JobAction.job_id == Job.id)
            .where(Job.root_id == root, Job.dry_run.is_(False), Job.status.in_(("pending", "running", "failed")),
                   JobAction.canonical_action_kind.in_(REMOVALS), JobAction.apply_status != "applied",
                   JobAction.lifecycle_closed.is_(False))):
        failed |= job.status == "failed" or status in {"failed", "refused"}
        outstanding.append((utc(job.created_at), 60 if job.payload.get("personal_removal") else 600))
        if job.payload.get("expiry_policy") == "remove-v1":
            if job.payload.get("entitlement_id"):
                grant = db.get(Entitlement, job.payload["entitlement_id"])
                if grant and grant.expires_at:
                    outstanding.append((utc(grant.expires_at), 600))
            for identifier in job.payload.get("grant_ids", []):
                acl = db.get(PermissionGrant, identifier)
                if acl and acl.expires_at:
                    outstanding.append((utc(acl.expires_at), 600))
    ages = [((now - start).total_seconds(), limit) for start, limit in outstanding]
    return RootStatus(worker_ok, int(age) if age is not None else None, phases,
                      int(max(a for a, _ in ages)) if ages else None,
                      any(a < 0 or a >= limit for a, limit in ages), failed)
