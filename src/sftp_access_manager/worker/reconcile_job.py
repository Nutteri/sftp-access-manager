"""Persist reviewable actions without applying them."""
from sqlalchemy.orm import Session

from sftp_access_manager.core.apply import ApplyService
from sftp_access_manager.core.models import ActionPlan
from sftp_access_manager.database.models import Job, JobAction
from sftp_access_manager.database.repositories import JobActionRepository
from sftp_access_manager.worker.jobs import JobService, JobType


def persist_workflow_reconcile_job(
    session: Session,
    *,
    managed_root: str,
    plan: ActionPlan,
    payload: dict[str, object],
    actor: str,
) -> tuple[Job, list[JobAction]]:
    """Create one pending reconcile job and persisted review actions."""
    if payload.get("managed_root", managed_root) != managed_root:
        raise ValueError("Reconciliation job root mismatch")
    # Queue eligibility and host dispatch both require a durable root binding.
    payload = {**payload, "managed_root": managed_root}
    job = JobService(session, managed_root=managed_root).create_job(
        JobType.RECONCILE,
        payload=payload,
        dry_run=False,
        actor=actor,
    )
    actions = ApplyService(
        executor=object(),
        managed_roots=(managed_root,),
        real_execution_enabled=False,
    ).create_persistent_actions(
        job_id=job.id,
        plan=plan,
        repository=JobActionRepository(session),
    )
    return job, actions
