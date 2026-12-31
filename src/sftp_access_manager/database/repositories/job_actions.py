"""Job action approval/apply state repository."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select, update

from sftp_access_manager.database import execution
from sftp_access_manager.database.models import JobAction
from sftp_access_manager.database.repositories.base import Repository


class JobActionRepository(Repository):
    """Persistence operations for durable job action state."""

    def create(
        self,
        *,
        job_id: str,
        action_index: int,
        action_kind: str,
        canonical_action_kind: str,
        action: dict[str, object],
        planned_action_hash: str,
        resource_type: str | None = None,
        resource_scope: str | None = None,
        resource_id: str | None = None,
        managed_root: str | None = None,
        approval_required: bool = True,
    ) -> JobAction:
        job_action = JobAction(
            job_id=job_id,
            action_index=action_index,
            action_kind=action_kind,
            canonical_action_kind=canonical_action_kind,
            action=action,
            planned_action_hash=planned_action_hash,
            resource_type=resource_type,
            resource_scope=resource_scope,
            resource_id=resource_id,
            managed_root=managed_root,
            approval_required=approval_required,
        )
        self.session.add(job_action)
        self.session.flush()
        return job_action

    def get(self, job_action_id: str) -> JobAction | None:
        return self.session.get(JobAction, job_action_id)

    def lifecycle_action(self, username: str, kind: str) -> JobAction | None:
        """Retain completed requests as a guard against replay and name reuse."""
        statement = select(JobAction).where(
            JobAction.action_kind == kind,
            JobAction.lifecycle_closed.is_(False),
            JobAction.resource_id == username,
        )
        return self.session.scalars(statement).one_or_none()

    def pending_lifecycle(self, username: str, kinds: tuple[str, ...]) -> JobAction | None:
        statement = select(JobAction).where(
            JobAction.resource_id == username,
            JobAction.action_kind.in_(kinds),
            JobAction.lifecycle_closed.is_(False),
            JobAction.apply_status != "applied",
        )
        return self.session.scalars(statement.execution_options(populate_existing=True)).one_or_none()

    def cancel_lifecycle(self, action: JobAction) -> None:
        action.lifecycle_closed = True
        action.apply_status = "cancelled"
        action.approval_required = False
        action.approved = False
        self.session.flush()

    def list_for_job(self, job_id: str) -> list[JobAction]:
        statement = select(JobAction).where(JobAction.job_id == job_id).order_by(JobAction.action_index)
        return list(self.session.scalars(statement))

    def list(self) -> list[JobAction]:
        """Return all persisted actions in stable creation order."""
        statement = select(JobAction).order_by(JobAction.created_at, JobAction.id)
        return list(self.session.scalars(statement))

    def record_approval(
        self,
        job_action: JobAction,
        *,
        planned_action_hash: str,
        approved_by: str,
        approved_at: datetime,
        approval_reason: str | None,
    ) -> JobAction:
        job_action.planned_action_hash = planned_action_hash
        job_action.approved = True
        job_action.approved_by = approved_by
        job_action.approved_at = approved_at
        job_action.approval_reason = approval_reason
        job_action.apply_status = "approved"
        job_action.apply_error = None
        self.session.flush()
        return job_action

    def mark_refused(self, job_action: JobAction, *, reason: str) -> JobAction:
        if self.session.info.get("protected_execution"):
            execution.transition(self.session, job_action, "refuse", reason)
            return job_action
        job_action.apply_status = "refused"
        job_action.apply_error = reason
        self.session.flush()
        return job_action

    def claim_for_apply(self, job_action: JobAction, *, actor: str, allowed_statuses: set[str]) -> bool:
        if self.session.info.get("protected_execution"):
            if job_action.apply_status not in allowed_statuses:
                return False
            execution.transition(self.session, job_action, "begin")
            return True
        statement = (
            update(JobAction)
            .where(JobAction.id == job_action.id, ~JobAction.lifecycle_closed,
                   JobAction.apply_status.in_(allowed_statuses))
            .values(
                apply_status="applying",
                applied_by=actor,
                apply_error=None,
                execution_attempts=JobAction.execution_attempts + 1,
            )
        )
        result = self.session.execute(statement)
        if result.rowcount != 1:
            self.session.refresh(job_action)
            return False
        self.session.flush()
        self.session.refresh(job_action)
        return True

    def mark_applied(self, job_action: JobAction, *, actor: str, applied_at: datetime) -> JobAction:
        if self.session.info.get("protected_execution"):
            execution.transition(self.session, job_action, "complete")
            return job_action
        job_action.apply_status = "applied"
        job_action.applied_by = actor
        job_action.applied_at = applied_at
        job_action.apply_error = None
        self.session.flush()
        return job_action

    def mark_failed(self, job_action: JobAction, *, actor: str, failed_at: datetime, error: str,
                    interrupted: bool = False) -> JobAction:
        if self.session.info.get("protected_execution"):
            execution.transition(self.session, job_action, "interrupt" if interrupted else "fail", error)
            return job_action
        job_action.apply_status = "failed"
        job_action.applied_by = actor
        job_action.applied_at = failed_at
        job_action.apply_error = error[:2048]
        self.session.flush()
        return job_action
