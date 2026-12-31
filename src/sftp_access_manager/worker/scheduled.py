"""Root-scoped periodic inventory and review queue. Never execute a repair here."""
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sftp_access_manager.config.settings import Settings
from sftp_access_manager.core.application_services import ReadOnlyManagementRepositories, ReadOnlyManagementService
from sftp_access_manager.core.apply import (
    SUPPORTED_APPLY_ACTION_KINDS, planned_action_hash, review_metadata_for_action, validate_persistent_action,
)
from sftp_access_manager.core.models import ActionPlan, PlannedAction
from sftp_access_manager.core.reconciler import ReconcilerService
from sftp_access_manager.database.models import AuditEvent, Job, JobAction
from sftp_access_manager.database.repositories import (
    AuditEventRepository, FolderRepository, InboundAuthorizedKeyRepository, JobActionRepository,
    PermissionGrantRepository, RoleRepository, UserRepository,
)
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.worker.reconcile_job import persist_workflow_reconcile_job


@dataclass(frozen=True)
class Scan:
    findings: int
    manual: int
    duplicates: int
    queued: int
    job_id: str | None


def acquire(db: Session, root: str) -> bool:
    bind_worker(db, root)
    if not db.info.get("root_id") or db.info.get("root_path") != root:
        raise ValueError("Scheduler requires a registered root")
    if db.get_bind().dialect.name == "postgresql":
        key = func.hashtextextended("sftpm.schedule." + db.info["root_id"], 0)
        return bool(db.scalar(select(func.pg_try_advisory_xact_lock(key))))
    return True


def inventory(db: Session, settings: Settings) -> ReadOnlyManagementService:
    return ReadOnlyManagementService(
        ReadOnlyManagementRepositories(
            UserRepository(db), RoleRepository(db), FolderRepository(db), PermissionGrantRepository(db),
            InboundAuthorizedKeyRepository(db), JobActionRepository(db), AuditEventRepository(db),
        ), settings=settings, managed_root=db.info["root_path"],
    )


def reviewable(action: PlannedAction, root: str) -> bool:
    if action.kind not in SUPPORTED_APPLY_ACTION_KINDS:
        return False
    try:
        metadata = review_metadata_for_action(action, managed_roots=(root,))
        validate_persistent_action(action, review_metadata=metadata, managed_roots=(root,))
    except ValueError:
        return False
    return True


def scan(db: Session, service: ReadOnlyManagementService, *, queue: bool, limit: int) -> Scan:
    root = db.info["root_path"]
    if service.managed_root != root:
        raise ValueError("Inventory root mismatch")
    report = service.generate_drift_report()
    plan = ReconcilerService().plan_from_drift_report(report)
    # Include failed work. An interrupted or refused repair requires operator review.
    seen = set(db.scalars(select(JobAction.planned_action_hash).join(Job).where(
        Job.root_id == db.info["root_id"], Job.dry_run.is_(False),
        Job.status.in_(("pending", "running", "failed")),
        JobAction.apply_status != "applied", JobAction.lifecycle_closed.is_(False),
    )))
    selected: list[PlannedAction] = []
    manual = len(report.items) - len(plan.actions)
    duplicates = 0
    for action in plan.actions:
        if action.kind.value == "remove_acl" or (
                action.kind.value == "set_acl" and action.parameters.get("permissions") == "r-x"):
            # A reduction needs a folder-specific impact preview and ordered cutoff.
            manual += 1
            continue
        if not reviewable(action, root):
            manual += 1
            continue
        from sftp_access_manager.core.directory_review import prepare
        action = prepare(db, root, action)
        if (action.directory_review or "").startswith("blocked"):
            manual += 1
            continue
        digest = planned_action_hash(action)
        if digest in seen:
            duplicates += 1
            continue
        seen.add(digest)
        if queue and len(selected) < limit:
            selected.append(action)
    job_id = None
    if selected:
        job, _ = persist_workflow_reconcile_job(
            db, managed_root=root, actor="scheduler",
            payload={"managed_root": root, "workflow": "scheduled_reconcile"},
            plan=ActionPlan(actions=tuple(selected), dry_run=True),
        )
        from sftp_access_manager.core.review_authority import stamp_external
        stamp_external(db, job, "scheduler")
        job_id = job.id
    return Scan(len(report.items), manual, duplicates, len(selected), job_id)


def record(db: Session, phase: str, result: str, details: dict[str, object]) -> None:
    db.add(AuditEvent(actor="scheduler", action="scheduled_" + phase, target_type="managed_root",
                      target_id=db.info["root_id"], result=result, metadata_json=details))
