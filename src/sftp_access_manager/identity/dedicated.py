"""Eligibility for an exclusive target assignment. Writers lock the target first."""
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.health import Check, Evidence, compare
from sftp_access_manager.database.models import Entitlement, HealthSnapshot, InboundAuthorizedKey, Job, JobAction, User


def unavailable(db: Session, target: User) -> str | None:
    history = list(db.scalars(select(Entitlement).where(Entitlement.target_id == target.id)))
    if any(not grant.deleted_at for grant in history):
        return "Target already assigned. Retire the existing assignment first."
    if any(not grant.disabled_at or (grant.provisioning_job_id and (
            not grant.provisioning_job or grant.provisioning_job.status not in
            {"succeeded", "cancelled", "rejected", "retired"})) for grant in history):
        return "Resolve prior provisioning before reassigning this account"
    keys = list(db.scalars(select(InboundAuthorizedKey).where(InboundAuthorizedKey.user_id == target.id)))
    if not history and not keys:
        return None
    retired = {grant.id: grant for grant in history}
    deadlines = [grant.deleted_at for grant in history if grant.deleted_at]
    for key in keys:
        grant = retired.get(key.entitlement_id or "")
        if key.enabled or not grant or not grant.disabled_at:
            return "Target has unresolved credentials"
        job_id = key.credential.removal_job_id if key.credential else grant.removal_job_id
        job = db.get(Job, job_id) if job_id else None
        if not job or job.root_id != target.root_id or job.status != "succeeded":
            return "Complete credential removal and session disconnection before reassignment"
        for action in db.scalars(select(JobAction).where(
                JobAction.job_id == job.id, JobAction.canonical_action_kind == "remove_authorized_key",
                JobAction.apply_status == "applied", JobAction.approved.is_(True))):
            params = action.action.get("parameters")
            if (isinstance(params, dict) and params.get("target_user") == target.username
                    and params.get("fingerprint") == key.fingerprint and action.applied_at):
                deadlines.append(action.applied_at)
                break
        else:
            return "Credential removal is unverified"
    check = Check("account", target.id, target.username, "", "Authorized keys",
                  "authorized_keys", (), target.updated_at.isoformat())
    snapshot = db.get(HealthSnapshot, target.root_id)
    raw = snapshot.evidence.get(check.key) if snapshot else None
    evidence = Evidence.model_validate(raw) if raw else None
    if (not evidence or not evidence.observed_at or evidence.observed != ()
            or compare(check, evidence, datetime.now(UTC)).coverage != "fresh"
            or any(evidence.observed_at <= date.replace(tzinfo=UTC) for date in deadlines)):
        return "Refresh Resource health and verify an empty key inventory after retirement"
    return None
