"""PostgreSQL worker queue. Commit intent before starting Linux operations."""
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import uuid4

from sqlalchemy import case, and_, or_, exists, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, aliased

from sftp_access_manager.core.expiry_policy import KINDS
from sftp_access_manager.database import execution
from sftp_access_manager.database.models import Job, JobAction, WorkerSlot
from sftp_access_manager.worker.apply import WorkerApplyService


@dataclass(frozen=True)
class Claim:
    token: str
    action_id: str


def clock(db: Session) -> datetime:
    # Use the database clock across competing worker processes.
    return db.execute(select(func.timezone("UTC", func.clock_timestamp()))).scalar_one()


def lock_slot(db: Session, instance: str, *, wait: bool = False) -> WorkerSlot | None:
    root = db.info["root_id"]
    query = select(WorkerSlot).where(WorkerSlot.root_id == root)
    if db.scalar(select(WorkerSlot.root_id).where(WorkerSlot.root_id == root)) is None:
        if db.info.get("protected_execution"):
            execution.idle(db, instance, "idle")
            return db.scalar(query.with_for_update(skip_locked=not wait))
        db.execute(insert(WorkerSlot).values(
            root_id=root, instance=instance, heartbeat_at=clock(db), state="idle"
        ).on_conflict_do_nothing(index_elements=["root_id"]))
    return db.scalar(query.with_for_update(skip_locked=not wait))


def eligible(db: Session, action_id: str | None = None, *, enforce_expiry: bool = False) -> JobAction | None:
    earlier = aliased(JobAction)
    sibling = aliased(Job)
    peer = aliased(JobAction)
    from sftp_access_manager.core.grant_cutoff import NAMES
    # In a batch two roles can be the last sources of the same access.
    # No account may reconnect between its cutoff and a sibling ACL write.
    unfinished = exists(select(peer.id).join(sibling, sibling.id == peer.job_id).where(
        sibling.root_id == Job.root_id, sibling.id != Job.id, sibling.status != "retired",
        sibling.payload["batch_id"].as_string() == Job.payload["batch_id"].as_string(),
        sibling.payload["folder_id"].as_string() == Job.payload["folder_id"].as_string(),
        peer.action_kind.not_in(NAMES), peer.apply_status != "applied",
    ).correlate(Job))
    allowed = and_(JobAction.approved.is_(True), JobAction.approved_at.is_not(None),
                   JobAction.approved_by.is_not(None), JobAction.apply_status == "approved")
    if enforce_expiry:
        allowed = or_(allowed, and_(
            Job.payload["expiry_policy"].as_string() == "remove-v1", Job.status == "pending",
            JobAction.approved.is_(False), JobAction.apply_status == "pending",
            JobAction.action_kind.in_([kind.value for kind in KINDS]), JobAction.execution_attempts == 0,
        ))
    query = select(JobAction).join(Job, Job.id == JobAction.job_id).where(
        Job.root_id == db.info["root_id"], Job.kind == "reconcile", Job.dry_run.is_(False),
        Job.status.in_(("pending", "failed", "running")),
        Job.payload["managed_root"].as_string() == db.info["root_path"],
        (JobAction.managed_root.is_(None) | (JobAction.managed_root == db.info["root_path"])),
        or_(JobAction.action_kind.not_in(NAMES), Job.payload["batch_id"].as_string().is_(None), ~unfinished),
        allowed, JobAction.approval_required.is_(True), JobAction.lifecycle_closed.is_(False),
        ~exists().where(earlier.job_id == Job.id, earlier.action_index < JobAction.action_index,
                        earlier.apply_status != "applied"),
    )
    if action_id is not None:
        query = query.where(JobAction.id == action_id)
    # Prefer revocations only among eligible actions. Never bypass claim or ordering guards.
    priority = case((and_(JobAction.canonical_action_kind == "remove_authorized_key",
                          JobAction.approved_by == "portal-removal-policy",
                          Job.payload["personal_removal"].as_string() == "revocation"), 0), else_=1)
    return db.scalar(query.order_by(priority, func.coalesce(JobAction.approved_at, JobAction.created_at),
                                    JobAction.id).limit(1)
                     .with_for_update(of=(Job, JobAction), skip_locked=action_id is None))


def release(db: Session, slot: WorkerSlot, state: str) -> None:
    if db.info.get("protected_execution"):
        execution.release(db, slot)
        return
    slot.token = slot.action_id = slot.action_hash = slot.claimed_at = None
    slot.state = state
    slot.heartbeat_at = clock(db)


def summarize(db: Session, job: Job) -> None:
    db.flush()
    if db.info.get("protected_execution"):
        execution.summarize(db, job)
        return
    statuses = dict(db.execute(select(JobAction.id, JobAction.apply_status)
                               .where(JobAction.job_id == job.id)).all())
    if any(value in {"failed", "refused"} for value in statuses.values()):
        job.status, job.error = "failed", "Review the failed or refused action before retrying"
    elif statuses and all(value == "applied" for value in statuses.values()):
        job.status, job.error = "succeeded", None
    else:
        job.status, job.error = "pending", None
    job.result = {**job.result, "action_statuses": statuses}


def interrupt(worker: WorkerApplyService, slot: WorkerSlot, actor: str) -> None:
    """An unconfirmed host outcome must never be replayed automatically."""
    db = worker.session
    db.info["execution_token"] = slot.token
    action = db.scalar(select(JobAction).where(JobAction.id == slot.action_id).with_for_update())
    if action and action.apply_status in {"approved", "pending"} and execution.current(db, slot):
        job = db.get(Job, action.job_id, with_for_update=True)
        if (job and job.status in {"pending", "running", "failed"} and not job.dry_run
                and not action.lifecycle_closed and job.root_id == db.info["root_id"]):
            worker.actions.mark_failed(action, actor=actor, failed_at=clock(db), interrupted=True,
                error="Interrupted execution. The host may have changed even with zero recorded attempts. "
                      "Verify the target before deciding whether to retire or retry.")
            summarize(db, job)
    worker.audit.log(actor=actor, action="worker_interrupted", target_type="job_action",
                     target_id=slot.action_id, result="review_required",
                     metadata={"host_outcome": "unknown", "claim_state": slot.state,
                               "claimed_at": slot.claimed_at.isoformat() if slot.claimed_at else None,
                               "committed_attempts": action.execution_attempts if action else None})
    release(db, slot, "interrupted")


def claim_digest(action: JobAction) -> str:
    from sftp_access_manager.core.review_authority import digest
    return digest([action.planned_action_hash, action.approved, action.approved_by, action.approval_reason,
                   action.approved_at.replace(tzinfo=None).isoformat() if action.approved_at else None])


def claim_one(worker: WorkerApplyService, instance: str, timeout: int, *,
              host_kinds: frozenset[str] = frozenset()) -> Claim | None:
    db = worker.session
    slot = lock_slot(db, instance)
    if slot is None:
        return None
    now = clock(db)
    if slot.token:
        if slot.claimed_at is not None and slot.claimed_at + timedelta(seconds=timeout) <= now:
            interrupt(worker, slot, instance)
        return None
    enabled = worker.apply.real_execution_enabled
    action = eligible(db, enforce_expiry=worker.apply.execution_policy.enforce_expiry) if enabled else None
    if not action:
        phase = "idle" if enabled else "disabled"
        if db.info.get("protected_execution"):
            execution.idle(db, instance, phase)
        else:
            slot.instance, slot.heartbeat_at, slot.state = instance, now, phase
        return None
    host = action.canonical_action_kind in host_kinds
    if db.info.get("protected_execution"):
        execution.reserve(db, slot, action, instance, claim_digest(action), host)
    else:
        slot.instance, slot.heartbeat_at = instance, now
        slot.token, slot.action_id = str(uuid4()), action.id
        slot.action_hash, slot.claimed_at = claim_digest(action), now
        slot.state = "host_pending" if host else "claimed"
    worker.audit.log(actor=instance, action="worker_claimed", target_type="job_action",
                     target_id=action.id, result="claimed", metadata={"attempt": action.execution_attempts + 1})
    assert slot.token
    return None if host else Claim(slot.token, action.id)
