"""Personal key issuance, one-time pickup and approved Linux reconciliation."""
from dataclasses import replace
from datetime import timedelta
import json

from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from sftp_access_manager.config.settings import Settings
from sftp_access_manager.core.drift import authorized_key_remove_action, authorized_keys_sync_action
from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.database.models import AuditEvent, Entitlement, InboundAuthorizedKey, JobAction
from sftp_access_manager.database.models.ssh_key import PortalCredential
from sftp_access_manager.database.repositories import InboundAuthorizedKeyRepository, JobActionRepository
from sftp_access_manager.identity.auth import now
from sftp_access_manager.identity.public_keys import PublicKey, REJECTION, parse_public_key
from sftp_access_manager.identity.enrollment import locked_membership
from sftp_access_manager.identity.entitlements import AccessConflict
from sftp_access_manager.identity.key_material import KeyStorageError, cipher, generate, seal, unseal
from sftp_access_manager.worker.reconcile_job import persist_workflow_reconcile_job


def binding(grant: Entitlement, credential: PortalCredential) -> bytes:
    return json.dumps([grant.root_id, grant.principal_id, grant.id, grant.target_id, credential.key_id,
                       credential.host, credential.port, credential.key.fingerprint]).encode()


def activity(db: Session, grant: Entitlement, credential: PortalCredential, event: str) -> None:
    db.add(AuditEvent(actor=grant.principal.username, action="portal_" + event, target_type="portal_key",
                      target_id=grant.principal_id, result="success",
                      details={"origin": credential.origin, "account": grant.target_name, "fingerprint": credential.key.fingerprint,
                               "key_id": credential.key_id, "entitlement_id": grant.id,
                               "job_id": credential.removal_job_id or credential.job_id,
                               "installation_job_id": credential.job_id,
                               "downloaded": credential.downloaded_at is not None,
                               "revoked": credential.revoked_at is not None}))


def latest(db: Session, grant: Entitlement) -> PortalCredential | None:
    return db.scalar(select(PortalCredential).join(InboundAuthorizedKey).where(
        InboundAuthorizedKey.entitlement_id == grant.id,
        InboundAuthorizedKey.user_id == grant.target_id
    ).order_by(PortalCredential.issued_at.desc()).limit(1))


def last_removal(db: Session, grant: Entitlement) -> str | None:
    """Keep earlier unresolved removals visible even after a later rotation succeeds."""
    claimed = exists().where(AuditEvent.target_type == "job_action", AuditEvent.target_id == JobAction.id,
                             AuditEvent.action == "worker_claimed", AuditEvent.timestamp >= JobAction.approved_at)
    rows = db.execute(select(JobAction.apply_status, JobAction.approved, JobAction.applied_at, claimed, PortalCredential.revoked_at)
                      .select_from(PortalCredential).join(InboundAuthorizedKey)
                      .outerjoin(JobAction, JobAction.job_id == PortalCredential.removal_job_id)
                      .where(InboundAuthorizedKey.entitlement_id == grant.id,
                             PortalCredential.removal_job_id.is_not(None)))
    states: set[str] = set()
    for status, approved, applied_at, started, revoked_at in rows:
        if status == "applied" and approved and applied_at:
            states.add("applied")
        elif status in {"approved", "pending", "applying"}:
            if revoked_at and now() - revoked_at >= timedelta(seconds=30):
                states.add("delayed")
            else:
                states.add("removing" if started or status == "applying" else "pending")
        else:
            states.add("failed")
    return next((value for value in ("failed", "delayed", "pending", "removing", "applied") if value in states), None)


def provisioned(db: Session, job_id: str) -> str:
    actions = list(db.scalars(select(JobAction).where(JobAction.job_id == job_id)))
    if not actions or any(a.apply_status in ("failed", "refused", "cancelled") for a in actions):
        return "failed"
    if all(a.approved and a.apply_status == "applied" and a.applied_at for a in actions):
        return "applied"
    return "pending"


def state(db: Session, grant: Entitlement, item: PortalCredential | None, settings: Settings) -> str:
    if not grant.effective:
        return "unavailable"
    if not item:
        return "none"
    if item.expires_at <= now():
        return "expired"
    if item.revoked_at or not item.key.enabled:
        return "revoked"
    if item.sealed and not item.sealed.startswith(b"SFTP1:"):
        return "host_changed"  # Legacy passphrase-protected pickup requires rotation.
    if (item.host, item.port) != (settings.portal_host, settings.portal_port):
        return "host_changed"
    status = provisioned(db, item.job_id)
    if status != "applied":
        return status
    if item.origin == "imported":
        return "imported"
    return "downloaded" if item.downloaded_at else "ready"


def queue(db: Session, grant: Entitlement, key: InboundAuthorizedKey, action: PlannedAction,
          actor: str, *, removal: str | None = None) -> str:
    root = db.info["root_path"]
    action.parameters.setdefault("resource_scope", root)
    job, actions = persist_workflow_reconcile_job(
        db, managed_root=root, actor=actor,
        plan=ActionPlan(actions=(replace(action, requires_approval=True),), dry_run=True),
        payload={**({"expiry_policy": "remove-v1"} if db.info.get("enforce_expiry") and actor == "expiry-worker" else {}),
                 **({"personal_removal": removal, "owner_id": grant.principal_id, "requested_by": actor} if removal else {}),
                 "managed_root": root, "operation": "portal_key", "user_id": grant.target_id,
                 "username": grant.target_name, "entitlement_id": grant.id, "key_id": key.id})
    if removal:
        record, = actions
        if (removal not in {"revocation", "rotation"} or action.kind != ActionKind.REMOVE_AUTHORIZED_KEY
                or not grant.target or grant.root_id != db.info["root_id"] or actor != grant.principal.username
                or key.enabled or not key.credential or not key.credential.revoked_at or key.credential.sealed
                or key.user_id != grant.target_id or key.entitlement_id != grant.id
                or action.parameters["public_key"] != authorized_key_remove_action(grant.target, key).parameters["public_key"]):
            raise AccessConflict("Personal key removal unavailable")
        JobActionRepository(db).record_approval(
            record, planned_action_hash=record.planned_action_hash, approved_at=now(),
            approved_by="portal-removal-policy", approval_reason="Personal key " + removal)
        db.add(AuditEvent(actor=actor, action="portal_removal_authorized", target_type="job",
                          target_id=job.id, result="success",
                          details={"entitlement_id": grant.id, "key_id": key.id, "policy": removal,
                                   "account": grant.target_name, "action_hash": record.planned_action_hash}))
    if (action.kind == ActionKind.SYNC_AUTHORIZED_KEYS
            and locked_membership(db, grant.principal_id).enrollment_policy == "automatic"):
        record, = actions
        if (not grant.effective or grant.target is None or key.entitlement_id != grant.id
                or key.user_id != grant.target_id or actor != grant.principal.username
                or action.parameters["desired_keys"] != authorized_keys_sync_action(grant.target, [key]).parameters["desired_keys"]
                or len(action.parameters["desired_keys"]) != 1):
            raise AccessConflict("Credential enrollment unavailable")
        JobActionRepository(db).record_approval(
            record, planned_action_hash=record.planned_action_hash, approved_at=now(),
            approved_by="portal-enrollment-policy", approval_reason="Automatic personal public key enrollment")
        db.add(AuditEvent(actor=actor, action="portal_enrollment_authorized", target_type="job",
                          target_id=job.id, result="success",
                          details={"entitlement_id": grant.id, "key_id": key.id, "policy": "automatic"}))
    from sftp_access_manager.core.review_authority import stamp_external
    stamp_external(db, job, "portal")
    return job.id


def retire(db: Session, grant: Entitlement, item: PortalCredential, event: str, *, rotation: bool = False) -> None:
    if item.revoked_at or not grant.target or item.key.entitlement_id != grant.id:
        raise AccessConflict("Credential already retired or unavailable")
    item.revoked_at = now()
    item.sealed = None
    item.key.enabled = False
    actor = "expiry-worker" if event == "expired" else grant.principal.username
    reason = ("rotation" if rotation else "revocation") if event == "revoked" else None
    item.removal_job_id = queue(db, grant, item.key, authorized_key_remove_action(grant.target, item.key),
                                actor, removal=reason)
    activity(db, grant, item, event)
    db.flush()


def validate_import(db: Session, grant: Entitlement, value: str) -> tuple[PublicKey, tuple[str | int | None, ...]]:
    """Preview public material only. Never disclose another user's reservation."""
    member = locked_membership(db, grant.principal_id)
    if not grant.effective or not grant.target or member.provisioning_policy not in {"import", "choice"}:
        raise AccessConflict("Public key import unavailable")
    try:
        parsed = parse_public_key(value)
    except ValueError:
        raise AccessConflict(REJECTION) from None
    old = latest(db, grant)
    return parsed, (grant.root_id, grant.principal_id, grant.id, grant.target_id, member.policy_revision,
                    old.key_id if old else None, int(bool(old and old.revoked_at)), parsed.fingerprint)


def require_capacity(db: Session, grant: Entitlement) -> None:
    """Called under the portal entitlement lock, before any mutation or key generation."""
    entries = select(PortalCredential).join(InboundAuthorizedKey).where(
        InboundAuthorizedKey.entitlement_id == grant.id)
    if db.scalar(entries.where(PortalCredential.issued_at > now() - timedelta(minutes=1)).offset(1).limit(1)):
        raise AccessConflict("Two keys requested in the last minute. Wait a minute before retrying.")
    pending = exists().where(JobAction.job_id == PortalCredential.job_id,
                             JobAction.apply_status.in_(("pending", "approved", "applying")),
                             ~JobAction.lifecycle_closed)
    removed = exists().where(JobAction.job_id == PortalCredential.removal_job_id,
                             JobAction.apply_status == "applied", JobAction.applied_at.is_not(None))
    if db.scalar(entries.where(pending | (PortalCredential.removal_job_id.is_not(None) & ~removed)).limit(1)):
        raise AccessConflict("Key installation or removal is outstanding. Check its status before retrying.")


def issue(db: Session, grant: Entitlement, settings: Settings,
          previous: str | None, *, public_key: str | None = None, session_digest: str = "",
          challenge: str = "", signature: str = "") -> PortalCredential:
    if not settings.portal_host:
        raise KeyStorageError("Portal host unavailable")
    imported = None
    if public_key is not None:
        from sftp_access_manager.identity.key_proof import verify
        imported, context = validate_import(db, grant, public_key)
        if not session_digest:
            raise AccessConflict(REJECTION)
        try:
            verify(imported, session_digest, context, challenge, signature)
        except ValueError:
            raise AccessConflict(REJECTION) from None
    if not imported and locked_membership(db, grant.principal_id).provisioning_policy not in {"generate", "choice"}:
        raise AccessConflict("Key generation unavailable")
    old = latest(db, grant)
    if not grant.effective or not grant.target:
        raise AccessConflict("Target access unavailable")
    require_capacity(db, grant)
    if old and not old.revoked_at:
        if previous != old.key_id:
            raise AccessConflict("Refresh and confirm rotation of the current credential")
        retire(db, grant, old, "revoked", rotation=True)
    elif previous:
        raise AccessConflict("Credential has changed")
    pair = None if imported else generate()
    material = imported or pair
    assert material is not None
    issued = now()
    if not grant.effective:
        raise AccessConflict("Access expired")
    expiry = issued + timedelta(days=settings.portal_key_days)
    try:
        key = InboundAuthorizedKeyRepository(db).create(
            user_id=grant.target.id, entitlement_id=grant.id, public_key=material.public,
            fingerprint=material.fingerprint, label="Personal SFTP credential")
    except ValueError:
        raise AccessConflict(REJECTION) from None
    job_id = queue(db, grant, key, authorized_keys_sync_action(grant.target, [key]), grant.principal.username)
    item = PortalCredential(origin="imported" if imported else "generated", key_id=key.id, key=key, root_id=grant.root_id, job_id=job_id, issued_at=issued,
                            expires_at=min(expiry, grant.expires_at or expiry),
                            host=settings.portal_host, port=settings.portal_port)
    if pair:
        item.sealed = b"SFTP1:" + seal(cipher(settings), pair.private_file, binding(grant, item))
    db.add(item)
    activity(db, grant, item, "rotated" if previous else "imported" if imported else "requested")
    db.flush()
    return item


def collect(db: Session, grant: Entitlement, item: PortalCredential, settings: Settings) -> bytes:
    if (locked_membership(db, grant.principal_id).provisioning_policy not in ("generate", "choice")
            or item.origin != "generated" or state(db, grant, item, settings) != "ready" or not item.sealed or not item.key.authorized
            or item.key.entitlement_id != grant.id):
        raise AccessConflict("Credential unavailable for pickup")
    protected = unseal(cipher(settings), item.sealed[6:], binding(grant, item))
    item.sealed = None
    item.downloaded_at = now()
    activity(db, grant, item, "downloaded")
    db.commit()
    return protected


def expire_credentials(db: Session) -> int:
    grants = list(db.scalars(select(Entitlement).join(
        InboundAuthorizedKey, InboundAuthorizedKey.entitlement_id == Entitlement.id
    ).join(PortalCredential).where(
        PortalCredential.expires_at <= now(), PortalCredential.revoked_at.is_(None),
        Entitlement.root_id == db.info["root_id"]
    ).order_by(Entitlement.id).limit(100).with_for_update(of=Entitlement, skip_locked=True)))
    count = 0
    for grant in grants:
        item = latest(db, grant)
        if item and not item.revoked_at and item.expires_at <= now():
            retire(db, grant, item, "expired")
            count += 1
    return count
