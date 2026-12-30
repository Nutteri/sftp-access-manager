"""Job repository."""

from __future__ import annotations

from sqlalchemy import select

from sftp_access_manager.database.models import Job
from sftp_access_manager.database.repositories.base import Repository


class JobRepository(Repository):
    """Persistence operations for jobs."""

    def create(
        self,
        *,
        kind: str,
        payload: dict[str, object] | None = None,
        dry_run: bool = True,
    ) -> Job:
        job = Job(kind=kind, payload=payload or {}, dry_run=dry_run)
        self.session.add(job)
        self.session.flush()
        return job

    def get(self, job_id: str) -> Job | None:
        return self.session.get(Job, job_id)

    def list(self) -> list[Job]:
        return list(self.session.scalars(select(Job).order_by(Job.created_at)))

    def latest_grant_job(self, role_id: str, folder_id: str) -> Job | None:
        statement = select(Job).where(
            Job.payload["workflow"].as_string() == "grant_lifecycle",
            Job.payload["role_id"].as_string() == role_id,
            Job.payload["folder_id"].as_string() == folder_id,
        ).order_by(Job.created_at.desc(), Job.id.desc()).limit(1)
        return self.session.scalar(statement)

    def mark_running(self, job: Job) -> Job:
        job.status = "running"
        job.error = None
        self.session.flush()
        return job

    def mark_succeeded(
        self,
        job: Job,
        *,
        result: dict[str, object],
        logs: list[str],
    ) -> Job:
        job.status = "succeeded"
        job.result = result
        job.logs = logs
        job.error = None
        self.session.flush()
        return job

    def mark_failed(self, job: Job, *, error: str, logs: list[str] | None = None) -> Job:
        job.status = "failed"
        job.error = error
        if logs is not None:
            job.logs = logs
        self.session.flush()
        return job
