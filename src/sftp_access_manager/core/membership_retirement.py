"""Verify historical missing memberships after a reviewed account deletion."""
from datetime import UTC, datetime

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.health import Comparison
from sftp_access_manager.core.health_inventory import attempt
from sftp_access_manager.core.key_retirement import Retirement, _absent
from sftp_access_manager.database.models import Finding, Job, JobAction, Role, User


def verify_membership_retirement(db: Session, item: Finding, service: ReadOnlyManagementService,
                                 evaluated_at: datetime) -> Retirement | None:
    root, path = db.info["root_id"], db.info["root_path"]
    if (item.root_id != root or item.rule != "drift" or item.active_key != item.identity
            or item.state not in {"open", "investigating", "exception_requested", "excepted"}
            or service.managed_root != path or not service.settings.managed_host):
        return None
    try:
        row = Comparison.model_validate(item.comparison)
    except ValidationError:
        return None
    ev = row.evidence
    if (row.kind != "account" or row.property != "Roles" or row.collector != "group"
            or not row.difference or row.coverage != "fresh" or not row.desired
            or not ev or ev.collector != "group" or ev.outcome != "success"
            or ev.observed is None or not set(ev.observed) < set(row.desired)
            or ev.previous_desired != row.desired or not ev.observed_at or ev.observed_at != ev.attempted_at
            or ev.revision != row.policy_revision or ev.attempted_revision != row.policy_revision
            or ev.observed_at.astimezone(UTC).replace(tzinfo=None) != item.last_seen
            or item.verified_at != item.last_seen):
        return None
    if db.scalar(select(User.id).where(User.root_id == root,
                                      (User.id == row.resource_id) | (User.username == row.name))):
        return None
    roles = list(db.scalars(select(Role).where(Role.root_id == root, Role.name.in_(row.desired))))
    expected = {role.linux_group: role.managed_gid for role in roles}
    if len(expected) != len(row.desired) or any(r.retired or r.managed_gid is None for r in roles):
        return None
    records = list(db.execute(select(Job, JobAction).join(JobAction, JobAction.job_id == Job.id).where(
        Job.root_id == root, Job.kind == "reconcile", Job.status == "succeeded", Job.dry_run.is_(False),
        Job.payload["user_id"].as_string() == row.resource_id,
        JobAction.action_kind.in_(("disable_user", "enable_user", "delete_user")),
        JobAction.apply_status == "applied", JobAction.applied_at > item.last_seen,
        JobAction.applied_at <= evaluated_at.astimezone(UTC).replace(tzinfo=None),
    ).order_by(JobAction.applied_at)))
    if len(records) != 2:
        return None
    (disable, first), (deletion, last) = records
    parameters = first.action.get("parameters")
    if not isinstance(parameters, dict):
        return None
    uid = parameters.get("uid")
    if (type(uid) is not int or not 1000 <= uid < 65534 or not first.applied_at or not last.applied_at
            or first.applied_at >= last.applied_at or first.action["parameters"].get("remove_groups") != expected
            or first.action["parameters"].get("defer_memberships")):
        return None
    for (job, action), kind in zip(records, ("disable_user", "delete_user"), strict=True):
        p = action.action.get("parameters")
        if (job.payload.get("operation") != kind or job.payload.get("username") != row.name
                or job.payload.get("managed_root") != path or action.managed_root != path
                or action.resource_scope != path or action.action_kind != kind or action.canonical_action_kind != kind
                or action.action.get("kind") != kind or not isinstance(p, dict) or p.get("resource_scope") != path
                or p.get("uid") != uid or p.get("username") != row.name or p.get("user_id") != row.resource_id
                or not action.approved or not action.approved_by or not action.approved_at or not action.applied_at
                or action.approved_at > action.applied_at or not action.applied_by or action.execution_attempts < 1):
            return None
    if not attempt(lambda: _absent(service, row.name, uid)):
        return None
    groups = attempt(service.get_inventory_groups)
    if not groups or any(row.name in g.members for g in groups):
        return None
    for name, gid in expected.items():
        if [(g.name, g.gid) for g in groups if g.name == name or g.gid == gid] != [(name, gid)]:
            return None
    return Retirement(deletion.id, (disable.id,), uid)
