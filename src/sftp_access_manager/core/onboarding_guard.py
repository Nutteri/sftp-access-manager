"""Check the approved access dependencies again before each onboarding action."""
from hashlib import sha256
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import Entitlement, Job, JobAction, User
from sftp_access_manager.identity.auth import now


def access_snapshot(db: Session, target: User) -> str:
    # Exclude managed_gid because allocating it is itself a step of this job.
    memberships = sorted((role.id, role.linux_group, role.enabled, role.retired, role.delete_job_id)
                         for role in target.roles)
    grants = sorted((g.id, g.role_id, g.folder_id, g.folder.path, g.folder.enabled, g.folder.retired,
                     g.folder.retirement_job_id, g.permission.value, g.recursive, g.access_enabled,
                     g.expiry_utc.isoformat() if g.expiry_utc else None)
                    for role in target.roles for g in role.permission_grants)
    audience = list(db.scalars(select(Entitlement.id).where(
        Entitlement.target_id == target.id, Entitlement.deleted_at.is_(None),
        Entitlement.disabled_at.is_(None)).order_by(Entitlement.id)))
    encoded = json.dumps([target.id, target.username, target.sftp_root_folder_id, memberships, grants, audience])
    return sha256(encoded.encode()).hexdigest()


def check_onboarding(db: Session, job: Job, action: JobAction) -> None:
    if job.payload.get("workflow") != "access_request":
        return
    target = db.scalar(select(User).where(User.id == job.payload.get("user_id")).with_for_update()
                       .execution_options(populate_existing=True))
    grant = db.scalar(select(Entitlement).where(Entitlement.provisioning_job_id == job.id).with_for_update()
                      .execution_options(populate_existing=True))
    if (not target or not target.access_enabled or not grant or grant.target_id != target.id
            or grant.principal_id != job.payload.get("person_id") or not grant.principal.is_active
            or grant.principal.deleted_at or grant.disabled_at or grant.deleted_at
            or (grant.expires_at and grant.expires_at <= now())
            or job.root_id != grant.root_id or target.root_id != grant.root_id
            or action.job_id != job.id or job.payload.get("access_snapshot") != access_snapshot(db, target)):
        raise ValueError("Access request dependencies changed")
