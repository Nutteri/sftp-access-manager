"""Read-only pilot qualification under the existing root-bound worker grants."""
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.ssh_public_keys import normalize_ssh_public_key_identity
from sftp_access_manager.database.models import (
    AuditEvent, Entitlement, InboundAuthorizedKey, Job, JobAction, User,
)
from sftp_access_manager.database.models.ssh_key import PortalCredential
from sftp_access_manager.runtime.scheduler import scheduled_phases


def clean(phase: str, data: object) -> bool:
    if not isinstance(data, dict):
        return False
    if phase == "drift":
        return (all(type(data.get(k)) is int and data[k] == 0
                    for k in ("findings", "manual", "duplicates", "queued"))
                and type(data.get("queue_enabled")) is bool and "job_id" in data and data["job_id"] is None)
    if phase == "findings":
        return all(type(data.get(k)) is int and data[k] == 0 for k in ("differences", "incomplete"))
    return type(data.get("expired")) is int and data["expired"] >= 0


def phase_healthy(db: Session, phase: str, now: datetime, *, signoff: bool) -> bool:
    from sftp_access_manager.worker.phase_journal import unfinished
    pending = unfinished(db, phase)
    if pending and (signoff or not timedelta() <= now - pending.timestamp <= timedelta(seconds=120)):
        return False
    root = db.info["root_id"]
    rows = list(db.scalars(select(AuditEvent).where(
        AuditEvent.root_id == root, AuditEvent.actor == "scheduler",
        AuditEvent.action == "scheduled_" + phase,
    ).order_by(AuditEvent.timestamp.desc()).limit(2)))
    if not rows or (len(rows) == 2 and rows[0].timestamp == rows[1].timestamp):
        return False
    event = rows[0]
    if (event.target_type != "managed_root" or event.target_id != root or event.result != "success"
            or not timedelta(0) <= now - event.timestamp <= timedelta(minutes=15)):
        return False
    data = event.metadata_json
    if signoff or not isinstance(data, dict) or phase not in {"drift", "findings"}:
        return clean(phase, data)
    # A successful scan can discover deviations during ordinary operations.
    keys = ("differences", "incomplete") if phase == "findings" else ("findings", "manual", "duplicates", "queued")
    if not all(type(data.get(k)) is int and data[k] >= 0 for k in keys):
        return False
    if phase == "findings":
        return data["incomplete"] == 0
    return (type(data.get("queue_enabled")) is bool and "job_id" in data
            and (isinstance(data["job_id"], str) and bool(data["job_id"]) if data["queued"]
                 else data["job_id"] is None))


def check_schedule(db: Session, now: datetime) -> None:
    for phase in scheduled_phases(True):
        if not phase_healthy(db, phase, now, signoff=True):
            raise ValueError("Missing or unhealthy scheduler evidence for " + phase)


def matches_key(action: JobAction, key: InboundAuthorizedKey, user: User, *, install: bool) -> bool:
    params = action.action.get("parameters")
    if not isinstance(params, dict) or params.get("target_user") != user.username:
        return False
    rows = params.get("desired_keys") if install else [params]
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        return False
    return (rows[0].get("fingerprint") == key.fingerprint
            and rows[0].get("public_key") == normalize_ssh_public_key_identity(key.public_key))


def check_evidence(db: Session, now: datetime) -> None:
    check_schedule(db, now)
    root = db.info["root_id"]
    start = now - timedelta(hours=24)
    if db.scalar(select(Job.id).where(Job.root_id == root, Job.dry_run.is_(False),
                                      Job.status.in_(("pending", "running"))).limit(1)):
        raise ValueError("Worker queue still active")
    applied = {job.id: (job.payload, action) for job, action in db.execute(
        select(Job, JobAction).join(JobAction, JobAction.job_id == Job.id).where(
            Job.root_id == root, Job.status == "succeeded", Job.dry_run.is_(False),
            JobAction.approved.is_(True), JobAction.apply_status == "applied",
            JobAction.execution_attempts > 0, JobAction.applied_at.between(start, now),
        )) if job.payload.get("managed_root") == db.info["root_path"]}
    origins: set[str] = set()
    for item, key, user in db.execute(
        select(PortalCredential, InboundAuthorizedKey, User)
        .join(InboundAuthorizedKey, InboundAuthorizedKey.id == PortalCredential.key_id)
        .join(User, User.id == InboundAuthorizedKey.user_id)
        .join(Entitlement, Entitlement.id == InboundAuthorizedKey.entitlement_id)
        .where(PortalCredential.root_id == root, User.root_id == root, Entitlement.root_id == root,
               Entitlement.target_id == User.id, InboundAuthorizedKey.enabled.is_(False),
               PortalCredential.revoked_at.between(start, now))
    ):
        if not user.access_enabled or item.job_id not in applied or item.removal_job_id not in applied:
            continue
        install, sync = applied[item.job_id]
        remove, delete = applied[item.removal_job_id]
        if (any(p.get("operation") != "portal_key" or p.get("key_id") != key.id
                or p.get("user_id") != user.id or p.get("entitlement_id") != key.entitlement_id
                for p in (install, remove))
                or sync.canonical_action_kind != "sync_authorized_keys"
                or delete.canonical_action_kind != "remove_authorized_key"
                or not matches_key(sync, key, user, install=True)
                or not matches_key(delete, key, user, install=False)
                or remove.get("personal_removal") != "revocation"
                or delete.approved_by != "portal-removal-policy"
                or not item.revoked_at or not sync.applied_at or not delete.applied_at
                or not item.issued_at <= sync.applied_at <= item.revoked_at <= delete.applied_at):
            continue
        if ((item.origin == "generated" and item.downloaded_at
             and sync.applied_at <= item.downloaded_at <= item.revoked_at)
                or (item.origin == "imported" and item.downloaded_at is None)):
            origins.add(item.origin)
    if origins != {"generated", "imported"}:
        raise ValueError("Missing generated or imported key lifecycle evidence")

    opened: dict[str, AuditEvent] = {}
    for event in db.scalars(select(AuditEvent).where(
            AuditEvent.root_id == root, AuditEvent.target_type == "finding", AuditEvent.result == "success",
            AuditEvent.action.in_(("finding.opened", "finding.recurred", "finding.resolved")),
            AuditEvent.timestamp.between(start, now)).order_by(AuditEvent.timestamp)):
        if not event.target_id or not event.details.get("resource_id"):
            continue
        if event.action != "finding.resolved":
            if (event.actor == "scheduler" and event.details.get("actor_id") is None
                    and event.details.get("property") == "Directory" and event.details.get("rule") == "drift"
                    and event.details.get("coverage") == "fresh"):
                opened[event.target_id] = event
            continue
        first = opened.get(event.target_id)
        job_id = event.details.get("job_id")
        if not first or not isinstance(job_id, str) or job_id not in applied:
            continue
        payload, action = applied[job_id]
        if (payload.get("workflow") == "finding_repair" and payload.get("finding_id") == event.target_id
                and action.canonical_action_kind == "create_directory" and action.applied_at
                and first.details.get("resource_name")
                and action.action.get("parameters", {}).get("path") == first.details["resource_name"]
                and first.timestamp <= action.applied_at < event.timestamp
                and first.details["resource_id"] == event.details["resource_id"]
                and event.details.get("coverage") == "fresh" and event.details.get("rule") == "drift"
                and event.details.get("state") == "resolved" and event.details.get("outcome") == "verified"):
            return
    raise ValueError("Missing independently verified scheduled directory finding")
