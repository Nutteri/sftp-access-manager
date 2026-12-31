"""Fence dispatch with a committed token and hold the slot lock until commit."""
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.apply import (
    canonical_action_kind, deserialize_planned_action, group_parameter, validate_persistent_action,
)
from sftp_access_manager.core.models import ActionKind
from sftp_access_manager.core.onboarding_guard import check_onboarding
from sftp_access_manager.database import execution
from sftp_access_manager.database.models import Folder, Job, JobAction, Role, User
from sftp_access_manager.identity.boundary import bind_job
from sftp_access_manager.rbac.action_scope import review_metadata_for_action
from sftp_access_manager.worker.apply import WorkerApplyService
from sftp_access_manager.worker.queue import Claim, claim_digest, clock, eligible, interrupt, lock_slot, release, summarize


def validate_current(db: Session, record: JobAction, root: str) -> None:
    action = deserialize_planned_action(record.action)
    kind = canonical_action_kind(action)
    review = review_metadata_for_action(action, managed_roots=(root,))
    if (action.kind.value != record.action_kind or kind.value != record.canonical_action_kind
            or any(getattr(record, name) != getattr(review, name)
                   for name in ("managed_root", "resource_type", "resource_id", "resource_scope"))
            or record.managed_root not in (None, root)):
        raise ValueError("Review metadata mismatch")
    validate_persistent_action(action, review_metadata=review, managed_roots=(root,))
    params = action.parameters
    if kind == ActionKind.CREATE_DIRECTORY:
        folder = db.scalar(select(Folder).where(Folder.path == params["path"]).with_for_update())
        if not folder or folder.retired or not folder.enabled or ("mode" in params and folder.mode != params["mode"]):
            raise ValueError("Stale directory plan")
    if kind in (ActionKind.CREATE_USER, ActionKind.ADD_GROUP_MEMBERSHIP, ActionKind.REMOVE_USER_FROM_GROUP):
        user = db.scalar(select(User).where(User.username == params["username"]).with_for_update())
        if not user:
            raise ValueError("Missing account")
        if kind == ActionKind.CREATE_USER:
            folder = user.sftp_root_folder
            if (not user.access_enabled or user.root_id != db.info["root_id"]
                    or (user.sftp_root_folder_id is not None and folder is None)
                    or (folder is not None and folder.root_id != user.root_id)
                    or (folder.path if folder else root) != record.resource_scope):
                raise ValueError("Account scope changed")
    if kind in (ActionKind.CREATE_GROUP, ActionKind.ADD_GROUP_MEMBERSHIP, ActionKind.REMOVE_USER_FROM_GROUP):
        role = db.scalar(select(Role).where(Role.linux_group == group_parameter(action)).with_for_update())
        if not role or role.retired or (not role.enabled and kind != ActionKind.REMOVE_USER_FROM_GROUP):
            raise ValueError("Missing or disabled role")
        if kind == ActionKind.CREATE_GROUP and "resource_scope" in params:
            if record.resource_id != role.id or record.resource_scope != root:
                raise ValueError("Group review no longer matches the role or root")


def dispatch(worker: WorkerApplyService, instance: str, claim: Claim, timeout: int) -> str:
    db = worker.session
    slot = lock_slot(db, instance, wait=True)
    if (not slot or slot.instance != instance or slot.token != claim.token
            or slot.action_id != claim.action_id):
        return "lost"
    db.info["execution_token"] = slot.token
    # Match the API lock order before acquiring any job or target row locks.
    if db.get_bind().dialect.name == "postgresql":
        from sqlalchemy import text
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                   {"key": "ownership:" + db.info["root_id"]})
    if not slot.claimed_at or slot.claimed_at + timedelta(seconds=timeout) <= clock(db):
        interrupt(worker, slot, instance)
        return "interrupted"
    record = eligible(db, claim.action_id, enforce_expiry=worker.apply.execution_policy.enforce_expiry)
    if not record or not execution.current(db, slot):
        worker.audit.log(actor=instance, action="worker_withdrawn", target_type="job_action",
                         target_id=claim.action_id, result="skipped")
        release(db, slot, "withdrawn")
        return "withdrawn"
    job = db.get(Job, record.job_id)
    if job is None:
        raise RuntimeError("Missing job")
    bind_job(db, job, worker.apply.managed_roots)
    try:
        if claim_digest(record) != slot.action_hash or (record.approved and not (record.approved_by or "").strip()):
            raise ValueError("Approval changed")
        check_onboarding(db, job, record)
        validate_current(db, record, db.info["root_path"])
        if job.payload.get("workflow") == "access_request" and (
                record.action_index == 0 or record.action_kind == "create_directory"):
            from pathlib import PurePosixPath
            from sftp_access_manager.core.provisioning_parent import require_parent
            from sftp_access_manager.linux.inventory import LinuxInventoryService

            parents = {str(PurePosixPath(str(deserialize_planned_action(a.action).parameters["path"])).parent)
                       for a in worker.actions.list_for_job(job.id) if a.action_kind == "create_directory"}
            for parent in parents:
                require_parent(LinuxInventoryService(worker.apply.executor, managed_host=True),
                               db.info["root_path"], parent)
    except (ValueError, KeyError, TypeError):
        worker.actions.mark_refused(record, reason="Review scope, target or approval changed")
        worker.audit.log(actor=instance, action="worker_review_refused", target_type="job_action",
                         target_id=record.id, result="refused")
    else:
        worker.apply_job_action(record.id, actor=instance)
    summarize(db, job)
    status = record.apply_status
    release(db, slot, status)
    return status
