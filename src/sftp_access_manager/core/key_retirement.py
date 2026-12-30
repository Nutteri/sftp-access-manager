"""Verify historical key drift using scoped execution records and fresh host inventory."""
from dataclasses import dataclass
from datetime import UTC, datetime
import re

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.health import Comparison
from sftp_access_manager.core.health_inventory import attempt, fingerprint
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.database.models import Entitlement, Finding, Job, JobAction, User


@dataclass(frozen=True)
class Retirement:
    deletion: str
    removals: tuple[str, ...]
    uid: int


def _absent(service: ReadOnlyManagementService, name: str, uid: int) -> bool:
    root = HostRoot(service.managed_root)
    path = root.key_file(name)
    users = service.get_inventory_users()
    if not any(u.username == "root" and u.uid == 0 for u in users):
        return False
    if any(u.username == name or u.uid == uid for u in users):
        return False
    parent = service.health_metadata(root.keys)
    return bool(parent and parent.path == root.keys and parent.file_type == "directory"
                and service.health_metadata(path) is None
                and service.health_metadata(root.keys + "/" + name) is None)


def verify_retirement(db: Session, item: Finding, service: ReadOnlyManagementService,
                      evaluated_at: datetime) -> Retirement | None:
    root, path = db.info["root_id"], db.info["root_path"]
    if (item.root_id != root or service.managed_root != path or not service.settings.managed_host
            or item.rule != "drift" or item.state not in {"open", "investigating", "exception_requested", "excepted"}
            or item.active_key != item.identity or item.comparison.get("collector") != "authorized_keys"):
        return None
    try:
        row = Comparison.model_validate(item.comparison)
    except ValidationError:
        return None
    evidence = row.evidence
    if (row.coverage != "fresh" or not row.difference or not evidence
            or evidence.collector != "authorized_keys" or evidence.outcome != "success"
            or not evidence.observed or evidence.previous_desired != row.desired or not evidence.observed_at
            or evidence.attempted_revision != row.policy_revision
            or evidence.revision != row.policy_revision or evidence.observed_at != evidence.attempted_at
            or evidence.observed_at.astimezone(UTC).replace(tzinfo=None) != item.last_seen
            or item.verified_at != item.last_seen
            or len(set(evidence.observed)) != len(evidence.observed)):
        return None
    personal = row.kind == "end user" and row.property.startswith("Keys for ")
    if not personal and (row.kind != "account" or row.property != "Authorized keys"):
        return None
    # Only surplus account keys can be proved removed. Missing expected keys
    # and mixed differences need separate evidence. Personal scope stays exact.
    desired = set(row.desired)
    observed = set(evidence.observed)
    if (len(desired) != len(row.desired) or not desired < observed
            or (desired and personal)
            or any(not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]", key)
                   for key in desired)):
        return None
    surplus = observed - desired
    name = row.property.removeprefix("Keys for ") if personal else row.name
    if db.scalar(select(User.id).where(User.root_id == root, User.username == name)):
        return None

    # Cascades remove key rows. The executed jobs retain the original account ID,
    # entitlement ID, exact key material and deletion UID across retirement.
    records = db.execute(select(Job, JobAction).join(JobAction, JobAction.job_id == Job.id).where(
        Job.root_id == root, Job.kind == "reconcile", Job.status == "succeeded", Job.dry_run.is_(False),
        Job.payload["username"].as_string() == name,
        JobAction.managed_root == path, JobAction.resource_scope == path,
        JobAction.action_kind.in_(("delete_user", "remove_authorized_key")),
        JobAction.apply_status == "applied", JobAction.execution_attempts > 0,
        JobAction.applied_at > item.last_seen,
        JobAction.applied_at <= evaluated_at.astimezone(UTC).replace(tzinfo=None),
    ))
    removed: dict[str, tuple[str, str, datetime]] = {}
    deletions: list[tuple[str, str, int, datetime]] = []
    for job, action in records:
        params = action.action.get("parameters")
        target = job.payload.get("user_id")
        if (not isinstance(params, dict) or not isinstance(target, str) or not target
                or job.payload.get("managed_root") != path or params.get("resource_scope") != path
                or action.canonical_action_kind != action.action_kind or not action.applied_at
                or action.action.get("kind") != action.action_kind or not action.applied_by):
            continue
        if action.action_kind == "delete_user":
            uid = params.get("uid")
            if (job.payload.get("operation") == "delete_user" and action.approved
                    and action.approved_by and action.approved_at and action.approved_at <= action.applied_at
                    and params.get("user_id") == target and params.get("username") == name
                    and type(uid) is int and 1000 <= uid < 65534):
                deletions.append((target, job.id, uid, action.applied_at))
            continue
        key = params.get("public_key")
        grant_id = job.payload.get("entitlement_id")
        if not isinstance(key, str) or not isinstance(grant_id, str) or params.get("target_user") != name:
            continue
        digest = attempt(lambda: fingerprint(key))
        if not digest or digest not in surplus or params.get("fingerprint") != digest:
            continue
        grant = db.scalar(select(Entitlement).where(
            Entitlement.id == grant_id, Entitlement.root_id == root, Entitlement.target_name == name,
            Entitlement.target_id.is_(None), Entitlement.disabled_at.is_not(None)))
        if not grant or (personal and grant.principal_id != row.resource_id):
            continue
        operation = job.payload.get("operation")
        if not ((operation == "entitlement_revocation" and grant.removal_job_id == job.id)
                or (operation == "portal_key" and job.payload.get("key_id"))):
            continue
        if digest in removed:
            return None
        removed[digest] = (target, job.id, action.applied_at)
    if removed.keys() != surplus or len(deletions) != 1:
        return None
    target, deletion, uid, deleted = deletions[0]
    if (not personal and row.resource_id != target) or any(
            owner != target or at >= deleted for owner, _, at in removed.values()):
        return None
    if db.scalar(select(User.id).where(User.root_id == root, User.id == target)):
        return None
    if not attempt(lambda: _absent(service, name, uid)):
        return None
    return Retirement(deletion, tuple(sorted({job for _, job, _ in removed.values()})), uid)
