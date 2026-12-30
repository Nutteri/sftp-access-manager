"""Read-only, selected-root policy and runtime evidence."""
from datetime import UTC, datetime

from fastapi import Depends, FastAPI
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.api.dependencies import get_current_principal, request_session
from sftp_access_manager.api.rbac_route_inventory import OVERVIEW_PERMISSIONS
from sftp_access_manager.core.access_requests import Requests
from sftp_access_manager.database.models import AuditEvent, Job, JobAction, Principal
from sftp_access_manager.rbac.permissions import AUDIT_READ, DRIFT_READ

CERTIFICATE_DAYS = 14
KEY_DAYS = 7
REVIEW_HOURS = 24


class PolicySummary(BaseModel):
    root: str
    enrollment: str
    version: int
    certificate_days: int = CERTIFICATE_DAYS
    key_days: int = KEY_DAYS
    review_hours: int = REVIEW_HOURS


class Activity(BaseModel):
    result: str
    at: datetime
    job: str | None = None


class RuntimeSummary(BaseModel):
    root: str
    worker: Activity | None
    scheduler: dict[str, Activity | None]


def register_administration(app: FastAPI) -> None:
    from sftp_access_manager.api.app import require_permission_scope

    @app.get("/policies")
    def policy_summary(actor: Principal = Depends(get_current_principal),
                       db: Session = request_session) -> PolicySummary:
        for permission in (*OVERVIEW_PERMISSIONS, DRIFT_READ):
            require_permission_scope(db, actor, permission, db.info["root_path"])
        settings, version = Requests(db, actor).policy()
        return PolicySummary(root=db.info["root_path"], enrollment=settings.enrollment_policy, version=version)

    @app.get("/system-health")
    def runtime_summary(actor: Principal = Depends(get_current_principal),
                        db: Session = request_session) -> RuntimeSummary:
        for permission in (*OVERVIEW_PERMISSIONS, AUDIT_READ):
            require_permission_scope(db, actor, permission, db.info["root_path"])
        root = db.info["root_id"]
        action = db.execute(select(JobAction.applied_at, JobAction.apply_status, Job.id)
            .join(Job, Job.id == JobAction.job_id)
            .where(Job.root_id == root, JobAction.applied_at.is_not(None))
            .order_by(JobAction.applied_at.desc(), JobAction.id.desc()).limit(1)).first()
        worker = Activity(at=action[0].replace(tzinfo=UTC), result=action[1], job=action[2]) if action else None
        phases: dict[str, Activity | None] = {}
        for phase in ("drift", "findings", "credentials", "entitlements", "grants"):
            last = db.execute(select(AuditEvent.timestamp, AuditEvent.result).where(
                AuditEvent.root_id == root, AuditEvent.actor == "scheduler", AuditEvent.target_type == "managed_root",
                AuditEvent.target_id == root, AuditEvent.action == "scheduled_" + phase)
                .order_by(AuditEvent.timestamp.desc(), AuditEvent.id.desc()).limit(1)).first()
            phases[phase] = Activity(at=last[0].replace(tzinfo=UTC), result=last[1] or "unknown") if last else None
        return RuntimeSummary(root=db.info["root_path"], worker=worker, scheduler=phases)
