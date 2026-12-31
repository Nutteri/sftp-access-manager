"""A deployment may authorize first-attempt, due, exact removals only."""
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.core.ssh_public_keys import normalize_ssh_public_key_identity as identity
from sftp_access_manager.database.models import (
    AuditEvent, Entitlement, InboundAuthorizedKey, Job, JobAction, PermissionGrant,
)
from sftp_access_manager.identity.auth import now

KINDS = (ActionKind.REMOVE_AUTHORIZED_KEY, ActionKind.REMOVE_ACL, ActionKind.REMOVE_DEFAULT_ACL,
         ActionKind.TERMINATE_SFTP_SESSIONS, ActionKind.VERIFY_GRANT_ACCESS)


def authorized(db: Session, record: JobAction, action: PlannedAction) -> bool:
    root = db.info.get("root_id")
    path = db.info.get("root_path")
    if (not root or not path or record.managed_root != path
            or record.approved or record.approved_by or record.approved_at or record.approval_reason
            or not record.approval_required or record.apply_status != "pending" or record.execution_attempts
            or record.lifecycle_closed or (not action.destructive and action.kind != ActionKind.VERIFY_GRANT_ACCESS) or not action.requires_approval
            or action.kind not in KINDS):
        return False
    job = db.get(Job, record.job_id)
    if (not job or job.root_id != root or job.kind != "reconcile" or job.dry_run
            or job.status != "pending" or job.payload.get("managed_root") != path
            or job.payload.get("expiry_policy") != "remove-v1"):
        return False
    if action.kind == ActionKind.REMOVE_AUTHORIZED_KEY:
        return expired_key(db, job, action)
    if action.kind in (ActionKind.TERMINATE_SFTP_SESSIONS, ActionKind.VERIFY_GRANT_ACCESS):
        from sftp_access_manager.core.grant_cutoff import require_step
        from sftp_access_manager.core.review_authority import plan_digest
        evidence = job.result.get("submission")
        if (not isinstance(evidence, dict) or evidence.get("source") != "scheduler"
                or evidence.get("plan") != plan_digest(db, job)):
            return False
        require_step(db, job, record, action)
    return expired_acl(db, job, action)


def expired_key(db: Session, job: Job, action: PlannedAction) -> bool:
    payload = job.payload
    grant = db.scalar(select(Entitlement).where(
        Entitlement.id == payload.get("entitlement_id"), Entitlement.root_id == job.root_id
    ).with_for_update())
    if (not grant or not grant.target or grant.target.root_id != job.root_id
            or grant.target_id != payload.get("user_id") or grant.target.username != grant.target_name
            or grant.target_name != action.parameters.get("target_user")):
        return False
    due = now()
    for key in db.scalars(select(InboundAuthorizedKey).where(
            InboundAuthorizedKey.entitlement_id == grant.id, InboundAuthorizedKey.user_id == grant.target_id,
            InboundAuthorizedKey.enabled.is_(False)).order_by(InboundAuthorizedKey.id)):
        if identity(key.public_key) != identity(action.parameters["public_key"]):
            continue
        if payload.get("operation") == "entitlement_revocation":
            return bool(grant.disabled_at and grant.removal_job_id == job.id and grant.expires_at
                        and grant.expires_at <= grant.disabled_at <= due)
        item = key.credential
        return bool(payload.get("operation") == "portal_key" and payload.get("key_id") == key.id
                    and item and item.root_id == job.root_id and item.removal_job_id == job.id
                    and item.revoked_at and item.expires_at <= item.revoked_at <= due)
    return False


def expired_acl(db: Session, job: Job, action: PlannedAction) -> bool:
    payload = job.payload
    ids = payload.get("grant_ids")
    if (payload.get("workflow") != "grant_lifecycle" or payload.get("operation") != "expire"
            or not isinstance(ids, list) or not ids or payload.get("effective_permission") is not None
            or any(payload.get(name) != action.parameters.get(name)
                   for name in ("role_id", "folder_id", "path", "group"))):
        return False
    for grant_id in ids:
        grant = db.get(PermissionGrant, grant_id)
        if (not grant or grant.root_id != job.root_id or grant.enabled or not grant.disabled_at
                or grant.disabled_by != "grant-expiry-worker" or grant.role_id != payload["role_id"]
                or grant.folder_id != payload["folder_id"]):
            return False
        event = db.scalar(select(AuditEvent).where(
            AuditEvent.root_id == job.root_id, AuditEvent.target_id == grant_id,
            AuditEvent.actor == "grant-expiry-worker", AuditEvent.action == "grant_expired",
            AuditEvent.metadata_json["job_id"].as_string() == job.id))
        if not event or not isinstance(event.metadata_json.get("expires_at"), str):
            return False
        deadline = datetime.fromisoformat(event.metadata_json["expires_at"])
        disabled = grant.disabled_at
        if not disabled.tzinfo:
            disabled = disabled.replace(tzinfo=UTC)
        if not deadline.tzinfo or not deadline <= disabled <= datetime.now(UTC):
            return False
    return True
