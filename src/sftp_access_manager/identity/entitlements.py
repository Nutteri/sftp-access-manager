"""Root-scoped authorization and reviewable revocation of individual public keys."""
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import AuditEvent, Entitlement, InboundAuthorizedKey, Principal, User
from sftp_access_manager.identity.auth import now


class AccessConflict(ValueError):
    """The requested transition is incompatible with current access state."""


def record(db: Session, actor: str, grant: Entitlement, action: str) -> None:
    db.add(AuditEvent(actor=actor, action="entitlement_" + action, target_type="entitlement",
                      target_id=grant.id, result="success",
                      details={"principal_id": grant.principal_id, "target_id": grant.target_id,
                               "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
                               "removal_job_id": grant.removal_job_id}))


def create(db: Session, actor: Principal, person: Principal, target_id: str,
           expires: datetime | None) -> Entitlement:
    from sftp_access_manager.database.models import EndUserRoot
    membership = db.get(EndUserRoot, person.id)
    target = db.scalar(select(User).where(User.id == target_id).with_for_update())
    if (not membership or membership.root_id != db.info["root_id"] or not person.is_active or person.deleted_at
            or not target or target.root_id != membership.root_id or not target.access_enabled):
        raise AccessConflict("An active end user and active target in this root are required")
    from sftp_access_manager.identity.dedicated import unavailable
    reason = unavailable(db, target)
    if reason:
        raise AccessConflict(reason)
    if expires and expires <= now():
        raise AccessConflict("Expiration must be in the future")
    grant = Entitlement(root_id=membership.root_id, principal_id=person.id, target_id=target.id,
                        target_name=target.username, created_by_id=actor.id, expires_at=expires)
    db.add(grant)
    db.flush()
    record(db, actor.username, grant, "created")
    return grant


def disable(db: Session, actor: str, grant: Entitlement, event: str = "disabled") -> str | None:
    from sftp_access_manager.core.drift import authorized_key_remove_action
    from sftp_access_manager.core.models import ActionPlan
    from sftp_access_manager.worker.reconcile_job import persist_workflow_reconcile_job

    if grant.disabled_at or grant.deleted_at or grant.root_id != db.info["root_id"]:
        raise AccessConflict("Expected an enabled entitlement")
    grant.disabled_at = now()
    keys = list(db.scalars(select(InboundAuthorizedKey).where(
        InboundAuthorizedKey.entitlement_id == grant.id, InboundAuthorizedKey.enabled.is_(True)
    ).order_by(InboundAuthorizedKey.id).with_for_update()))
    if keys:
        target = grant.target
        if not target or any(k.user_id != target.id for k in keys):
            raise AccessConflict("Credential target mismatch")
        actions = tuple(authorized_key_remove_action(target, key) for key in keys)
        for action in actions:
            action.parameters.setdefault("resource_scope", db.info["root_path"])
        for key in keys:
            key.enabled = False
        root = db.info["root_path"]
        job, _ = persist_workflow_reconcile_job(
            db, managed_root=root, actor=actor, plan=ActionPlan(actions=actions, dry_run=True),
            payload={**({"expiry_policy": "remove-v1"} if event == "expired" and db.info.get("enforce_expiry") else {}),
                     "managed_root": root, "operation": "entitlement_revocation", "user_id": target.id,
                     "username": target.username, "entitlement_id": grant.id})
        if event == "expired":
            from sftp_access_manager.core.review_authority import stamp_external
            stamp_external(db, job, "scheduler")
        grant.removal_job_id = job.id
        for key in keys:
            if key.credential:
                key.credential.sealed = None
                key.credential.revoked_at = now()
                key.credential.removal_job_id = job.id
    record(db, actor, grant, event)
    db.flush()
    return grant.removal_job_id if keys else None


def change(db: Session, actor: Principal, grant: Entitlement, action: str, confirmation: str) -> None:
    if grant.deleted_at or confirmation != grant.target_name or grant.root_id != db.info["root_id"]:
        raise AccessConflict("Confirm the target account name")
    if action == "disable":
        disable(db, actor.username, grant)
        return
    if not grant.disabled_at:
        raise AccessConflict("Disable the entitlement first")
    if action == "restore":
        grant.disabled_at = None
        if not grant.effective:
            raise AccessConflict("Expired entitlement or inactive account")
    elif action == "delete":
        grant.deleted_at = now()
    else:
        raise AccessConflict("Unknown action")
    record(db, actor.username, grant, action)


def expire_due(db: Session) -> int:
    grants = list(db.scalars(select(Entitlement).where(
        Entitlement.root_id == db.info["root_id"], Entitlement.expires_at <= now(),
        Entitlement.disabled_at.is_(None), Entitlement.deleted_at.is_(None)
    ).order_by(Entitlement.id).with_for_update(skip_locked=True).limit(100)))
    for grant in grants:
        disable(db, "expiry-worker", grant, "expired")
    return len(grants)
