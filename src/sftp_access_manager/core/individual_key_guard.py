"""Reject obsolete sync or removal plans for individually owned public keys."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.core.ssh_public_keys import normalize_ssh_public_key_identity as identity
from sftp_access_manager.database.models import InboundAuthorizedKey, Job, JobAction, User


def individual_key_refusal(db: Session, action: PlannedAction, job_id: str | None = None,
                           *, policy_enrolled: bool = False, policy_removed: bool = False) -> str | None:
    name = action.parameters.get("target_user")
    target = db.scalar(select(User).where(User.username == name).with_for_update())
    if not target:
        return "Target account no longer exists in this root" if policy_removed or db.info.get("root_id") else None
    keys = list(db.scalars(select(InboundAuthorizedKey).where(
        InboundAuthorizedKey.user_id == target.id).order_by(InboundAuthorizedKey.id)
        .with_for_update().execution_options(populate_existing=True)))
    if db.info.get("root_id"):
        from sftp_access_manager.database.models import Entitlement
        owner = db.scalar(select(Entitlement.id).where(
            Entitlement.target_id == target.id, Entitlement.deleted_at.is_(None)))
        if action.kind == ActionKind.SYNC_AUTHORIZED_KEYS and any(
                k.enabled and (not owner or k.entitlement_id != owner) for k in keys):
            return "Credential lacks the dedicated assignment"
        if action.kind == ActionKind.REMOVE_AUTHORIZED_KEY and owner and any(
                k.entitlement_id != owner and identity(k.public_key) == identity(action.parameters["public_key"])
                for k in keys):
            return "Removal predates the current assignment"
    job = db.get(Job, job_id) if job_id else None
    if policy_removed and (not job or job.payload.get("operation") != "portal_key"
                           or job.payload.get("personal_removal") not in ("revocation", "rotation")
                           or job.root_id != db.info.get("root_id") or job.payload.get("username") != name
                           or action.kind != ActionKind.REMOVE_AUTHORIZED_KEY):
        return "Invalid automatic key removal"
    if policy_enrolled and (not job or job.payload.get("operation") != "portal_key"
                            or action.kind != ActionKind.SYNC_AUTHORIZED_KEYS):
        return "Invalid automatic enrollment operation"
    if job and job.payload.get("operation") == "portal_key":
        key = next((k for k in keys if k.id == job.payload.get("key_id")), None)
        if (not key or not key.credential or key.entitlement_id != job.payload.get("entitlement_id")
                or target.id != job.payload.get("user_id")):
            return "Personal credential no longer belongs to this target"
        if policy_removed and (key.enabled or not key.credential.revoked_at or not key.entitlement
                               or key.entitlement.principal_id != job.payload.get("owner_id")
                               or key.entitlement.target_id != target.id or key.credential.root_id != job.root_id
                               or action.parameters.get("fingerprint") != key.fingerprint):
            return "Personal removal authorization changed"
        if action.kind == ActionKind.SYNC_AUTHORIZED_KEYS:
            from sftp_access_manager.identity.enrollment import permitted
            if (not key.entitlement or not key.entitlement.membership
                    or not permitted(key.entitlement.membership.provisioning_policy, key.credential.origin)):
                return "Credential method no longer authorized"
            if policy_enrolled and (not key.entitlement or not key.entitlement.membership
                                    or key.entitlement.membership.enrollment_policy != "automatic"):
                return "Automatic enrollment no longer authorized"
            planned = [identity(k["public_key"]) for k in action.parameters["desired_keys"]]
            if (not key.authorized or key.credential.job_id != job_id
                    or planned != [identity(key.public_key)]):
                return "Personal credential is no longer authorized"
            return None
        if key.credential.removal_job_id != job_id or identity(action.parameters["public_key"]) != identity(key.public_key):
            return "Credential removal no longer matches the job"
    owned = {identity(k.public_key) for k in keys if k.entitlement_id}
    if not owned and not db.info.get('root_id'):
        return None
    effective = {identity(k.public_key) for k in keys if k.authorized}
    if action.kind == ActionKind.REMOVE_AUTHORIZED_KEY:
        if identity(action.parameters["public_key"]) in effective:
            return "Key remains authorized"
    else:
        planned = {identity(k["public_key"]) for k in action.parameters["desired_keys"]}
        # A generic repair must never perform the first installation of an
        # unapproved, cancelled or failed personal credential.
        for key in keys:
            if key.authorized and key.credential and not db.scalar(select(JobAction.id).where(
                    JobAction.job_id == key.credential.job_id,
                    JobAction.action_kind == "sync_authorized_keys", JobAction.approved.is_(True),
                    JobAction.apply_status == "applied", JobAction.applied_at.is_not(None))):
                return "Personal enrollment must complete before reconciliation"
        if planned != effective or not target.access_enabled:
            return "Target or individual key access changed since approval"
    return None
