"""Transactional review decisions for ordered job plans."""
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.audit.event_store import AuditEventStore
from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.core.deprovision import STAGE_NAMES
from sftp_access_manager.database.models import Folder, Job, JobAction, Role
from sftp_access_manager.database.repositories import AuditEventRepository


class DecisionConflict(ValueError):
    """The reviewed state is no longer eligible."""


def lock_review(db: Session, job: Job) -> list[JobAction]:
    db.refresh(job, with_for_update=True)
    return list(db.scalars(select(JobAction).where(JobAction.job_id == job.id)
                           .order_by(JobAction.action_index).with_for_update()
                           .execution_options(populate_existing=True)))


def decide(db: Session, job: Job, actions: list[JobAction], *, actor: str, decision: str,
           reason: str, action_id: str | None) -> None:
    """Caller holds the job and action locks and authorizes every affected scope."""
    if not reason.strip() or decision not in {"withdraw", "reject", "cancel", "retire"}:
        raise DecisionConflict("A valid decision and reason are required")
    if job.status not in {"pending", "failed"} or job.dry_run or not actions:
        raise DecisionConflict("Only pending or failed execution plans can be reviewed")
    if any(a.apply_status == "applying" for a in actions):
        raise DecisionConflict("Execution in progress")
    remaining = [a for a in actions if a.apply_status != "applied"]
    if not remaining or any(a.lifecycle_closed for a in remaining):
        raise DecisionConflict("Plan already closed")
    target = next((a for a in remaining if a.id == action_id), None)
    if decision in {"withdraw", "reject"}:
        if not target or not target.approval_required:
            raise DecisionConflict("Select an open review action")
    elif action_id is not None:
        raise DecisionConflict("Job decisions apply to the whole plan")
    evidence = [{"id": a.id, "status": a.apply_status, "approver": a.approved_by}
                for a in remaining]
    if decision == "withdraw":
        if not target or target.apply_status != "approved" or not target.approved:
            raise DecisionConflict("Only unused approvals can be withdrawn")
        target.approved = False
        target.approved_at = target.approved_by = target.approval_reason = None
        # A distinct state keeps unattended expiry from claiming the action.
        target.apply_status = "withdrawn"
    else:
        if decision == "reject" and (not target or target.approved or
                                     target.apply_status not in {"pending", "withdrawn"}):
            raise DecisionConflict("Withdraw approval before rejection")
        if decision == "cancel" and (job.status != "pending" or len(remaining) != len(actions)
                                     or any(a.execution_attempts for a in actions)):
            raise DecisionConflict("Only untouched plans can be cancelled")
        if decision == "retire" and job.status != "failed" and not any(
                a.apply_status in {"failed", "refused"} for a in actions
        ) and len(remaining) == len(actions):
            raise DecisionConflict("Cancel untouched plans instead")
        untouched_repair = (job.payload.get("workflow") == "finding_repair"
                            and decision in ("reject", "cancel")
                            and all(not a.execution_attempts and a.apply_status == "pending" for a in actions))
        if job.payload.get("cutoff_policy") and not untouched_repair:
            raise DecisionConflict("Resolve outstanding session termination and verification first")
        if any(a.action_kind in STAGE_NAMES for a in remaining):
            raise DecisionConflict("Use the managed account cancellation workflow")
        # A drift repair does not own a grant revocation. Closing its job
        # leaves the underlying finding actionable and never changes policy.
        if (job.payload.get("workflow") != "finding_repair"
                and any(a.action_kind in {"remove_acl", "remove_default_acl"} for a in remaining)):
            raise DecisionConflict("Resolve outstanding ACL removals before closing this plan")
        for model, column in ((Role, Role.delete_job_id), (Folder, Folder.retirement_job_id)):
            for resource in db.scalars(select(model).where(column == job.id).with_for_update()):
                if any(a.execution_attempts for a in actions):
                    raise DecisionConflict("Review attempted resource retirement before retrying")
                setattr(resource, column.key, None)
        job.status = {"reject": "rejected", "cancel": "cancelled", "retire": "retired"}[decision]
        for action in remaining:
            action.approved = action.approval_required = False
            action.lifecycle_closed = True
            action.apply_status = "cancelled" if decision == "reject" and action != target else job.status
    record = dict(decision=decision, actor=actor, reason=reason.strip(), action_id=action_id,
                  at=datetime.now(UTC).isoformat())
    job.result = {**job.result, "last_decision": record,
                  "action_statuses": {a.id: a.apply_status for a in actions}}
    AuditLogger(AuditEventStore(AuditEventRepository(db))).log(
        actor=actor, action="job_" + decision, target_type="job", target_id=job.id,
        result="recorded", metadata={**record, "previous": evidence})
