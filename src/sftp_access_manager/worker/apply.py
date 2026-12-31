"""Worker-facing controlled apply orchestration."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.orm import Session

from sftp_access_manager.audit.event_store import AuditEventStore
from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.core.access_checks import verify_reconciled_access
from sftp_access_manager.core.apply import ApplyRefusedError, ApplyService, ApplyStatus
from sftp_access_manager.core.execution_policy import ExecutionPolicy
from sftp_access_manager.database.models import Job, JobAction
from sftp_access_manager.database.repositories import AuditEventRepository, JobActionRepository
from sftp_access_manager.identity.boundary import BoundaryViolation, bind_job
from sftp_access_manager.linux.executor import CommandExecutor


@dataclass(frozen=True, slots=True)
class WorkerApplyActionResult:
    """Worker-level result for one persistent apply action."""

    job_action_id: str
    action_hash: str
    action_kind: str
    canonical_action_kind: str
    status: str
    error: str | None = None


@dataclass(frozen=True, slots=True)
class WorkerApplySummary:
    """Structured summary for one worker apply run."""

    job_id: str
    total_actions: int
    applied_count: int
    failed_count: int
    skipped_count: int
    refused_count: int
    per_action_results: tuple[WorkerApplyActionResult, ...]
    stopped: bool = False
    stop_reason: str | None = None


class WorkerApplyService:
    """Worker-facing orchestrator for approved persistent apply actions."""

    def __init__(
        self,
        session: Session,
        *,
        executor: CommandExecutor,
        managed_roots: tuple[str, ...],
        real_execution_enabled: bool = False,
        execution_policy: ExecutionPolicy | None = None,
        commit_on_finish: bool = True,
    ) -> None:
        self.session = session
        self.commit_on_finish = commit_on_finish
        self.actions = JobActionRepository(session)
        self.audit = AuditLogger(AuditEventStore(AuditEventRepository(session)))
        self.apply = ApplyService(
            executor=executor,
            managed_roots=managed_roots,
            real_execution_enabled=real_execution_enabled,
            audit=self.audit,
            execution_policy=execution_policy,
        )

    def apply_job_action(
        self,
        job_action_id: str,
        *,
        actor: str = "worker",
        retry_failed: bool = False,
    ) -> WorkerApplySummary:
        """Apply one approved persistent job action."""
        job_action = self.actions.get(job_action_id)
        if job_action is None:
            raise ValueError(f"job action not found: {job_action_id}")
        return self._apply_actions(
            job_id=job_action.job_id,
            job_actions=(job_action,),
            actor=actor,
            continue_on_failure=False,
            retry_failed=retry_failed,
        )

    def apply_approved_job_actions(
        self,
        job_id: str,
        *,
        actor: str = "worker",
        continue_on_failure: bool = False,
    ) -> WorkerApplySummary:
        """Apply all approved pending actions for a job."""
        job_actions = tuple(self.actions.list_for_job(job_id))
        return self._apply_actions(
            job_id=job_id,
            job_actions=job_actions,
            actor=actor,
            continue_on_failure=continue_on_failure,
            retry_failed=False,
        )

    def _apply_actions(
        self,
        *,
        job_id: str,
        job_actions: tuple[JobAction, ...],
        actor: str,
        continue_on_failure: bool,
        retry_failed: bool,
    ) -> WorkerApplySummary:
        path = bind_job(self.session, self.session.get(Job, job_id), self.apply.managed_roots)
        if path:
            if any(action.managed_root and action.managed_root != path for action in job_actions):
                raise BoundaryViolation("Mismatched action root")
            self.apply.managed_roots = (path,)
        self.audit.worker_apply_job_started(actor=actor, job_id=job_id, action_count=len(job_actions))
        per_action_results: list[WorkerApplyActionResult] = []
        stopped = False
        stop_reason: str | None = None

        for job_action in job_actions:
            if not self._should_attempt(job_action, retry_failed=retry_failed):
                per_action_results.append(action_result(job_action, status=ApplyStatus.SKIPPED.value))
                continue
            try:
                result = self.apply.apply_persistent_action(
                    job_action,
                    repository=self.actions,
                    actor=actor,
                    retry_failed=retry_failed,
                )
            except ApplyRefusedError as exc:
                per_action_results.append(action_result(job_action, status=ApplyStatus.REFUSED.value, error=str(exc)))
                continue
            per_action_results.append(action_result(job_action, status=result.status.value, error=result.error))
            if result.status is ApplyStatus.FAILED and not continue_on_failure:
                stopped = True
                stop_reason = result.error or "action failed"
                break

        summary = build_summary(
            job_id=job_id,
            total_actions=len(job_actions),
            results=tuple(per_action_results),
            stopped=stopped,
            stop_reason=stop_reason,
        )
        if summary.stopped:
            self.audit.worker_apply_job_stopped(
                actor=actor,
                job_id=job_id,
                reason=summary.stop_reason or "stopped",
                applied_count=summary.applied_count,
                failed_count=summary.failed_count,
                skipped_count=summary.skipped_count,
                refused_count=summary.refused_count,
            )
        else:
            self.audit.worker_apply_job_completed(
                actor=actor,
                job_id=job_id,
                applied_count=summary.applied_count,
                failed_count=summary.failed_count,
                skipped_count=summary.skipped_count,
                refused_count=summary.refused_count,
            )
        self._record_grant_outcome(job_id, actor)
        attempted = {r.job_action_id for r in per_action_results if r.status in ("applied", "failed")}
        if attempted:
            job = self.session.get(Job, job_id)
            if job and not job.payload.get("cutoff_policy"):
                verify_reconciled_access(
                    self.session, self.apply.executor, self.apply.managed_roots, job,
                    [a for a in job_actions if a.id in attempted], actor,
                )
        if self.commit_on_finish:
            self.session.commit()
        else:
            self.session.flush()
        return summary

    def _record_grant_outcome(self, job_id: str, actor: str) -> None:
        job = self.session.get(Job, job_id)
        if not job or job.payload.get("workflow") != "grant_lifecycle":
            return
        self.session.refresh(job, with_for_update=True)
        if job.status in {"cancelled", "retired", "rejected"}:
            return
        actions = self.actions.list_for_job(job_id)
        if not actions:
            return
        statuses = {action.id: action.apply_status for action in actions}
        if self.session.info.get("protected_execution"):
            from sftp_access_manager.database.execution import summarize
            summarize(self.session, job)
        elif all(value == "applied" for value in statuses.values()):
            job.status = "succeeded"
            job.error = None
        elif any(value in {"failed", "refused"} for value in statuses.values()):
            job.status = "failed"
            job.error = "One or more grant actions failed or were refused"
        else:
            job.status = "pending"
            job.error = None
        if not self.session.info.get("protected_execution"):
            job.result = {**job.result, "action_statuses": statuses}
        self.audit.log(
            actor=actor, action="grant_reconciliation", target_type="job", target_id=job_id,
            result=job.status, metadata={"grant_id": job.payload.get("grant_id"), "action_statuses": statuses,
                                         "batch_id": job.payload.get("batch_id"), "grant_ids": job.payload.get("grant_ids")},
        )

    def _should_attempt(self, job_action: JobAction, *, retry_failed: bool) -> bool:
        if self.apply.execution_policy.enforce_expiry and job_action.apply_status == ApplyStatus.PENDING.value:
            return True
        if job_action.apply_status == ApplyStatus.APPROVED.value:
            return True
        if retry_failed and job_action.apply_status == ApplyStatus.FAILED.value:
            return True
        return False


def action_result(job_action: JobAction, *, status: str, error: str | None = None) -> WorkerApplyActionResult:
    """Build one worker action result."""
    return WorkerApplyActionResult(
        job_action_id=job_action.id,
        action_hash=job_action.planned_action_hash,
        action_kind=job_action.action_kind,
        canonical_action_kind=job_action.canonical_action_kind,
        status=status,
        error=error,
    )


def build_summary(
    *,
    job_id: str,
    total_actions: int,
    results: tuple[WorkerApplyActionResult, ...],
    stopped: bool,
    stop_reason: str | None,
) -> WorkerApplySummary:
    """Build aggregate worker apply summary counts."""
    return WorkerApplySummary(
        job_id=job_id,
        total_actions=total_actions,
        applied_count=sum(1 for result in results if result.status == ApplyStatus.APPLIED.value),
        failed_count=sum(1 for result in results if result.status == ApplyStatus.FAILED.value),
        skipped_count=sum(1 for result in results if result.status == ApplyStatus.SKIPPED.value),
        refused_count=sum(1 for result in results if result.status == ApplyStatus.REFUSED.value),
        per_action_results=results,
        stopped=stopped,
        stop_reason=stop_reason,
    )
