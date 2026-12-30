"""Transactional management of role-folder grants and their reconciliation jobs."""

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime

from sqlalchemy.orm import Session

from sftp_access_manager.audit.event_store import AuditEventStore
from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.core.application_services import ReadOnlyManagementError, ReadOnlyManagementService
from sftp_access_manager.core.apply import ApplyService
from sftp_access_manager.core.effective_access import PERMISSION_RANK, canonical_permission, highest_permission
from sftp_access_manager.core.models import ActionPlan
from sftp_access_manager.database.models import Folder, Job, PermissionGrant, Role
from sftp_access_manager.database.repositories import (
    AuditEventRepository, JobActionRepository, JobRepository, PermissionGrantRepository,
)
from sftp_access_manager.worker.jobs import JobService, JobType


class GrantConflict(ValueError):
    """The requested transition conflicts with current grant state."""


def effective_permission(repo: PermissionGrantRepository, role: Role, folder: Folder) -> str | None:
    levels = [g.permission.value for g in repo.list_for_folder(folder.id) if g.role_id == role.id]
    return highest_permission(levels) if levels else None


@dataclass(frozen=True, slots=True)
class MemberChange:
    username: str
    before: str | None
    after: str | None
    impact: str
    remaining_roles: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class GrantImpact:
    before: str | None
    after: str | None
    members: tuple[MemberChange, ...]
    plan: ActionPlan | None
    token: str


def preview_grant(
    session: Session, inventory: ReadOnlyManagementService, grant: PermissionGrant,
    operation: str, permission: str | None, actor: str,
    *, excluded: frozenset[str] = frozenset(), as_of: datetime | None = None,
) -> GrantImpact:
    """Project one change without modifying desired state or creating jobs."""
    role, folder = grant.role, grant.folder
    if grant.enabled and not grant.access_enabled and operation != "disable":
        raise GrantConflict("This grant has expired. Complete expiry processing first.")
    if operation == "update":
        if permission not in ("read", "write") or permission == canonical_permission(grant.permission.value):
            raise GrantConflict("Choose a different permission")
        if any(canonical_permission(g.permission.value) == permission and g.folder_id == folder.id for g in role.permission_grants):
            raise GrantConflict("This permission already exists for the role and folder")
    elif permission is not None:
        raise GrantConflict("Only updates accept a permission")
    elif (operation == "disable") != grant.enabled:
        raise GrantConflict("Grant state changed. Refresh grants before continuing.")
    repo = PermissionGrantRepository(session)
    active = repo.list_for_folder(folder.id)
    previous = [(g.role_id, g.permission.value) for g in active]
    projected = [
        (g.role_id, g.permission.value) for g in active
        if g.id != grant.id and g.id not in excluded
        and (as_of is None or g.expiry_utc is None or g.expiry_utc > as_of)
    ]
    if operation == "enable" or (operation == "update" and grant.enabled):
        projected.append((role.id, permission or grant.permission.value))

    def level(pairs: list[tuple[str, str]], roles: set[str]) -> str | None:
        values = [value for key, value in pairs if key in roles]
        return highest_permission(values) if values else None

    before, after = level(previous, {role.id}), level(projected, {role.id})
    members: list[MemberChange] = []
    identities = []
    for user in sorted(role.users, key=lambda member: member.username):
        assigned = {r.id: r.name for r in user.roles}
        enabled = user.access_enabled
        identities.append((user.id, enabled, sorted(assigned)))
        ids = set(assigned) if enabled else set()
        old, new = level(previous, ids), level(projected, ids)
        if not enabled:
            label = "inactive"
        elif old == new:
            label = "retained" if new else "unchanged"
        elif not new:
            label = "lost"
        elif not old or PERMISSION_RANK[new] > PERMISSION_RANK[old]:
            label = "increased"
        else:
            label = "downgraded"
        sources = tuple(sorted({assigned[key] for key, _ in projected if key in ids}))
        members.append(MemberChange(user.username, old, new, label, sources))
    try:
        entries = inventory.grant_inventory(folder)
    except ReadOnlyManagementError:
        observed = None
        plan = None
    else:
        observed = sorted((e.default, e.permissions) for e in entries
                          if e.entry_type == "group" and e.qualifier == role.linux_group)
        plan = inventory.project_grant(role, folder, entries, after)
    if operation == "delete" and (plan is None or plan.actions):
        raise GrantConflict("Complete disable reconciliation before deleting the grant")
    snapshot = [
        actor, operation, permission, grant.id, grant.updated_at.isoformat(), grant.enabled,
        grant.permission.value, role.id, role.name, role.linux_group, folder.id, folder.path,
        sorted((g.id, g.role_id, g.permission.value, str(g.expiry_utc)) for g in active),
        identities, [asdict(m) for m in members], observed,
    ]
    token = hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()
    return GrantImpact(before, after, tuple(members), plan, token)


def change_grant(
    session: Session, inventory: ReadOnlyManagementService, *, role: Role, folder: Folder,
    actor: str, reason: str, operation: str, grant: PermissionGrant | None = None,
    permission: str | None = None, review: GrantImpact | None = None,
    batch_id: str | None = None, grant_ids: tuple[str, ...] = (),
) -> Job:
    """Caller holds role and folder locks and commits the change, review actions and audit together."""
    repo = PermissionGrantRepository(session)
    before = effective_permission(repo, role, folder)
    metadata: dict[str, object] = {
        "workflow": "grant_lifecycle", "managed_root": inventory.managed_root,
        "role_id": role.id, "folder_id": folder.id,
        "group": role.linux_group, "path": folder.path, "reason": reason, "operation": operation,
        "actor": actor, "previous_effective_permission": before,
    }
    if batch_id:
        metadata.update(batch_id=batch_id, grant_ids=list(grant_ids))
        if review:
            metadata["previous_effective_permission"] = review.before
    if grant is not None:
        metadata.update(grant_id=grant.id, previous_permission=grant.permission.value,
                        previously_enabled=grant.enabled, recursive=grant.recursive)
        if operation == "update" and permission:
            if permission not in ("read", "write") or canonical_permission(grant.permission.value) == permission:
                raise GrantConflict("Permission is unchanged")
            if any(g.id != grant.id and canonical_permission(g.permission.value) == permission for g in role.permission_grants
                   if g.folder_id == folder.id):
                raise GrantConflict("This permission already exists for the role and folder")
            repo.update(grant, permission=permission)
        elif operation in ("enable", "disable"):
            enabled = operation == "enable"
            if grant.enabled == enabled:
                raise GrantConflict("Grant is already enabled" if enabled else "Grant is already disabled")
            repo.set_enabled(grant, enabled, actor=actor, reason=reason)
        elif operation == "delete":
            if grant.enabled:
                raise GrantConflict("Disable the grant before deletion")
            metadata.update(disabled_by=grant.disabled_by, disable_reason=grant.disable_reason,
                            disabled_at=grant.disabled_at.isoformat() if grant.disabled_at else None)
        else:
            raise GrantConflict("Invalid grant change")
        metadata.update(permission=None if operation == "delete" else grant.permission.value,
                        enabled=None if operation == "delete" else grant.enabled)
    elif operation != "reconcile" and not (batch_id and operation in ("bulk_disable", "expire")):
        raise GrantConflict("Grant required")
    metadata["effective_permission"] = effective_permission(repo, role, folder)
    root = inventory.managed_root
    if review is not None:
        if review.after != metadata["effective_permission"]:
            raise GrantConflict("Permission changed during review")
        plan = review.plan
        metadata["preview_token"] = review.token
        metadata["impact_counts"] = {
            label: sum(member.impact == label for member in review.members)
            for label in sorted({member.impact for member in review.members})
        }
    else:
        try:
            plan = inventory.grant_plan(role, folder)
        except ReadOnlyManagementError:
            plan = None
    if operation == "expire" and session.info.get("enforce_expiry"):
        if plan is None:
            raise GrantConflict("Expiry inventory unavailable. Retry the phase on the next timer.")
        metadata["expiry_policy"] = "remove-v1"
    if operation == "delete" and grant is not None:
        if plan is None or plan.actions:
            raise GrantConflict("Verify and complete disable reconciliation before deleting the grant")
        repo.delete(grant)
    job = JobService(session, managed_root=root).create_job(JobType.RECONCILE, payload=metadata, actor=actor, dry_run=False)
    jobs = JobRepository(session)
    audit = AuditLogger(AuditEventStore(AuditEventRepository(session)))
    if plan is None:
        error = "ACL inventory unavailable. Reconcile this role and folder again."
        jobs.mark_failed(job, error=error)
        audit.job_failed(actor=actor, job_id=job.id, job_type=job.kind, error=error)
        actions = ()
    else:
        actions = ApplyService(executor=object(), managed_roots=(root,)).create_persistent_actions(
            job_id=job.id, plan=plan, repository=JobActionRepository(session),
        )
        if not actions:
            jobs.mark_succeeded(job, result={"action_count": 0, "already_matches": True}, logs=[])
            inventory.verify_unchanged(session, job, actor)
    if operation == "expire" and actions:
        from sftp_access_manager.core.review_authority import stamp_external
        stamp_external(session, job, "scheduler")
    audit.log(
        actor=actor, action=f"grant_{operation}", target_type="permission_grant" if grant else "folder",
        target_id=grant.id if grant else folder.id, result="recorded",
        metadata={**metadata, "job_id": job.id, "job_status": job.status,
                  "action_ids": [action.id for action in actions]},
    )
    return job
