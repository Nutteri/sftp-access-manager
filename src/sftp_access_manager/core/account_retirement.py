"""Verify retirement of missing login-block evidence after account deletion."""
from dataclasses import dataclass
from datetime import UTC, datetime

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.health import Check, Comparison
from sftp_access_manager.core.health_inventory import attempt
from sftp_access_manager.core.key_retirement import _absent
from sftp_access_manager.database.models import AuditEvent, Finding, Job, JobAction, User


@dataclass(frozen=True)
class AccountRetirement:
    deletion: str
    disable: str
    uid: int
    observation: str | None


def _reviewed(job: Job, action: JobAction, kind: str, row: Comparison, path: str) -> int | None:
    params = action.action.get("parameters")
    if (job.kind != "reconcile" or job.status != "succeeded" or job.dry_run
            or job.payload.get("operation") != kind or job.payload.get("username") != row.name
            or job.payload.get("managed_root") != path or job.payload.get("user_id") != row.resource_id
            or action.action_kind != kind or action.canonical_action_kind != kind
            or action.action.get("kind") != kind or action.managed_root != path
            or action.resource_scope != path or not isinstance(params, dict)
            or params.get("resource_scope") != path or params.get("username") != row.name
            or params.get("user_id") != row.resource_id or not action.approval_required
            or not action.approved or not action.approved_by or not action.approved_at
            or action.apply_status != "applied" or not action.applied_at or not action.applied_by
            or action.approved_at > action.applied_at or action.execution_attempts < 1):
        return None
    uid = params.get("uid")
    return uid if type(uid) is int and 1000 <= uid < 65534 else None


def verify_account_retirement(db: Session, item: Finding, service: ReadOnlyManagementService,
                              evaluated_at: datetime) -> AccountRetirement | None:
    root, path = db.info["root_id"], db.info["root_path"]
    if (item.root_id != root or item.rule != "coverage" or item.active_key != item.identity
            or item.state not in {"open", "investigating", "exception_requested", "excepted"}
            or service.managed_root != path or not service.settings.managed_host):
        return None
    try:
        row = Comparison.model_validate(item.comparison)
    except ValidationError:
        return None
    ev = row.evidence
    if (row.kind != "account" or row.property != "Login blocked" or row.collector != "host expiry"
            or row.desired != ("blocked",) or row.coverage != "failed" or row.difference
            or not ev or ev.collector != row.collector or ev.outcome != "failed"
            or ev.attempted_revision != row.policy_revision
            or ev.attempted_at.astimezone(UTC).replace(tzinfo=None) != item.last_seen):
        return None
    if db.scalar(select(User.id).where(User.root_id == root,
                                      (User.id == row.resource_id) | (User.username == row.name))):
        return None

    # Include unsuccessful and conflicting actions. Never select a convenient pair.
    records = list(db.execute(select(Job, JobAction).join(JobAction, JobAction.job_id == Job.id).where(
        Job.root_id == root, Job.payload["user_id"].as_string() == row.resource_id,
        JobAction.action_kind.in_(("disable_user", "enable_user", "delete_user", "suspend_user", "set_user_expiry")),
    ).order_by(JobAction.applied_at)))
    if len(records) != 2:
        return None
    (disable, first), (deletion, last) = records
    uid = _reviewed(disable, first, "disable_user", row, path)
    if (uid is None or _reviewed(deletion, last, "delete_user", row, path) != uid
            or not first.applied_at or not last.applied_at or not last.approved_at
            or not first.applied_at <= item.first_seen <= item.last_seen < last.applied_at
            or first.applied_at >= last.approved_at
            or last.applied_at > evaluated_at.astimezone(UTC).replace(tzinfo=None)):
        return None

    observation = None
    for event in db.scalars(select(AuditEvent).where(
        AuditEvent.root_id == root, AuditEvent.actor == "host-expiry",
        AuditEvent.action == "login_expiry_observed", AuditEvent.target_type == "user",
        AuditEvent.target_id == row.resource_id, AuditEvent.timestamp >= first.applied_at,
        AuditEvent.timestamp <= last.applied_at,
    ).order_by(AuditEvent.timestamp, AuditEvent.id)):
        revision = event.metadata_json.get("revision")
        if event.result == "unblocked":
            return None
        if event.result == "blocked":
            if (event.metadata_json.get("uid") != uid or not isinstance(revision, str)
                    or Check(row.kind, row.resource_id, row.name, row.owner, row.property,
                             row.collector, row.desired, revision).revision != row.policy_revision):
                return None
            observation = event.id
    if not attempt(lambda: _absent(service, row.name, uid)):
        return None
    return AccountRetirement(deletion.id, disable.id, uid, observation)
