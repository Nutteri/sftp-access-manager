"""Provisioning job queue and orchestration."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any

from sqlalchemy.orm import Session

from sftp_access_manager.audit.event_store import AuditEventStore
from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.core.models import ActionPlan, PlannedAction
from sftp_access_manager.identity.boundary import bind_job, bind_worker
from sftp_access_manager.core.policy_engine import DEFAULT_MANAGED_ROOT
from sftp_access_manager.core.policy_service import PolicyRepositories, PolicyService
from sftp_access_manager.database.models import Job
from sftp_access_manager.database.repositories import (
    AuditEventRepository,
    FolderRepository,
    InboundAuthorizedKeyRepository,
    JobRepository,
    PermissionGrantRepository,
    RoleRepository,
    UserRepository,
)
from sftp_access_manager.linux.executor import dry_run_plan


class JobType(StrEnum):
    """Supported worker job types."""

    PREVIEW_APPLY_POLICY = "preview_apply_policy"
    PLAN_POLICY = "plan_policy"
    RECONCILE = "reconcile"
    CREATE_USER = "create_user"
    CREATE_FOLDER = "create_folder"
    GRANT_PERMISSION = "grant_permission"


class JobStatus(StrEnum):
    """Job status lifecycle."""

    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class JobExecutionResult:
    """Result of executing a worker job."""

    job: Job
    plan: ActionPlan | None


class JobService:
    """Create and execute backend jobs."""

    def __init__(
        self,
        session: Session,
        *,
        managed_root: str | PurePosixPath = DEFAULT_MANAGED_ROOT,
    ) -> None:
        self.session = session
        self.managed_root = managed_root
        self.jobs = JobRepository(session)
        self.audit = AuditLogger(AuditEventStore(AuditEventRepository(session)))

    def create_job(
        self,
        job_type: JobType,
        *,
        payload: dict[str, object] | None = None,
        dry_run: bool = True,
        actor: str = "system",
    ) -> Job:
        """Create a pending job in the database."""
        bind_worker(self.session, str(self.managed_root))
        job = self.jobs.create(kind=job_type.value, payload=payload, dry_run=dry_run)
        self.audit.job_created(actor=actor, job_id=job.id, job_type=job.kind, dry_run=job.dry_run)
        return job

    def execute_job(self, job_id: str, *, actor: str = "worker") -> JobExecutionResult:
        """Execute a job by ID and persist its result."""
        job = self.jobs.get(job_id)
        if job is None:
            raise ValueError(f"job not found: {job_id}")

        bind_job(self.session, job, (str(self.managed_root),))
        self.session.refresh(job, with_for_update=True)
        if job.status in {"cancelled", "retired", "rejected"}:
            raise ValueError("Closed job cannot be executed")
        self.jobs.mark_running(job)
        self.audit.job_started(actor=actor, job_id=job.id, job_type=job.kind)
        self.session.commit()

        try:
            plan = self._run_job(job)
        except Exception as exc:
            error = str(exc)
            self.jobs.mark_failed(job, error=error)
            self.audit.job_failed(actor=actor, job_id=job.id, job_type=job.kind, error=error)
            self.session.commit()
            return JobExecutionResult(job=job, plan=None)

        self.audit.policy_plan_generated(actor=actor, job_id=job.id, action_count=len(plan.actions))
        dry_run_results = dry_run_plan(plan)
        logs = [result.output for result in dry_run_results]
        self.jobs.mark_succeeded(
            job,
            result={
                "dry_run": True,
                "actions": [serialize_action(action) for action in plan.actions],
                "rendered_actions": logs,
            },
            logs=logs,
        )
        self.audit.job_succeeded(
            actor=actor,
            job_id=job.id,
            job_type=job.kind,
            action_count=len(plan.actions),
        )
        self.session.commit()
        return JobExecutionResult(job=job, plan=plan)

    def _run_job(self, job: Job) -> ActionPlan:
        job_type = JobType(job.kind)
        if not job.dry_run:
            raise ValueError("only dry-run jobs are supported")
        if job_type in (JobType.PREVIEW_APPLY_POLICY, JobType.PLAN_POLICY):
            return self._plan_policy(job.payload)
        raise ValueError(f"job type is not implemented yet: {job_type.value}")

    def _plan_policy(self, payload: dict[str, object]) -> ActionPlan:
        policy_service = PolicyService(
            PolicyRepositories(
                users=UserRepository(self.session),
                roles=RoleRepository(self.session),
                folders=FolderRepository(self.session),
                permission_grants=PermissionGrantRepository(self.session),
                inbound_authorized_keys=InboundAuthorizedKeyRepository(self.session),
            ),
            managed_root=str(payload.get("managed_root", self.managed_root)),
        )
        user_id = payload.get("user_id")
        if isinstance(user_id, str):
            return policy_service.plan_user_access(user_id)
        return policy_service.plan_all_access()


def serialize_action(action: PlannedAction) -> dict[str, Any]:
    """Serialize a planned action for job result storage."""
    return {
        "kind": action.kind.value,
        "description": action.description,
        "parameters": action.parameters,
        "destructive": action.destructive,
    }
