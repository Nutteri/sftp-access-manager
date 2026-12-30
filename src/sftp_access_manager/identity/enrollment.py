"""Serialize personal key enrollment with root-scoped policy changes."""
from typing import Literal
from sftp_access_manager.identity.public_keys import Provisioning

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import (
    EndUserRoot, Entitlement, InboundAuthorizedKey, Job, JobAction, Principal,
)
from sftp_access_manager.database.models.ssh_key import PortalCredential
from sftp_access_manager.identity.auth import audit
from sftp_access_manager.identity.entitlements import AccessConflict


def locked_membership(db: Session, person_id: str) -> EndUserRoot:
    member = db.scalar(select(EndUserRoot).where(
        EndUserRoot.principal_id == person_id, EndUserRoot.root_id == db.info["root_id"]
    ).with_for_update().execution_options(populate_existing=True))
    if not member:
        raise AccessConflict("End user unavailable")
    return member


def permitted(method: str, origin: str) -> bool:
    return ((origin == "generated" and method in ("generate", "choice"))
            or (origin == "imported" and method in ("import", "choice")))


def change_policy(db: Session, actor: Principal, person: Principal, policy: Literal["automatic", "manual"],
                  revision: int, reason: str, provisioning: Provisioning | None = None) -> list[str]:
    member = locked_membership(db, person.id)
    previous = member.enrollment_policy
    if member.policy_revision != revision:
        raise AccessConflict("Policy changed. Reload the user and review the current policy.")
    old_method = member.provisioning_policy
    if previous == policy and (not provisioning or old_method == provisioning):
        raise AccessConflict("Select a different enrollment policy.")
    member.provisioning_policy = provisioning or old_method
    member.enrollment_policy = policy
    member.policy_revision += 1
    pending: list[str] = []
    invalidated: list[str] = []
    if old_method != member.provisioning_policy or (previous != policy and policy == "manual"):
        # Lock the same actions the worker rechecks after claiming. Applied actions are immutable.
        query = (select(JobAction, Job, PortalCredential, Entitlement).join_from(JobAction, Job, Job.id == JobAction.job_id)
                 .join(PortalCredential, PortalCredential.job_id == Job.id)
                 .join(InboundAuthorizedKey, InboundAuthorizedKey.id == PortalCredential.key_id)
                 .join(Entitlement, Entitlement.id == InboundAuthorizedKey.entitlement_id)
                 .where(Job.root_id == member.root_id, PortalCredential.root_id == member.root_id,
                        Entitlement.root_id == member.root_id, Entitlement.principal_id == person.id,
                        PortalCredential.revoked_at.is_(None), Job.payload["operation"].as_string() == "portal_key",
                        JobAction.action_kind == "sync_authorized_keys")
                 .order_by(JobAction.id).with_for_update(of=(JobAction, PortalCredential)).execution_options(populate_existing=True))
        for action, job, item, grant in db.execute(query):
            if not permitted(member.provisioning_policy, item.origin):
                from sftp_access_manager.core.drift import authorized_key_remove_action
                from sftp_access_manager.database.repositories import JobActionRepository
                from sftp_access_manager.identity.auth import now
                from sftp_access_manager.identity.credentials import queue

                if action.apply_status == "applied" and (item.origin == "imported" or item.downloaded_at):
                    continue
                if not grant.target or item.key.user_id != grant.target_id or action.apply_status == "applying":
                    raise AccessConflict("Check the outstanding credential operation before changing policy")
                if action.apply_status != "applied":
                    JobActionRepository(db).cancel_lifecycle(action)
                    job.status = "cancelled"
                item.revoked_at = now()
                item.sealed = None
                item.key.enabled = False
                # A claimed or interrupted install can have host effects. Require independent removal review.
                item.removal_job_id = queue(db, grant, item.key, authorized_key_remove_action(grant.target, item.key),
                                            actor.username)
                pending.append(item.removal_job_id)
                invalidated.append(job.id)
                continue
            if (policy != "manual" or action.apply_status != "approved"
                    or action.approved_by != "portal-enrollment-policy"):
                continue
            action.approved = False
            action.approved_by = None
            action.approved_at = None
            action.approval_reason = None
            action.apply_status = "pending"
            pending.append(action.job_id)
    audit(db, actor, "enrollment_policy_changed", person, previous=previous, policy=policy,
          previous_provisioning=old_method, provisioning_policy=member.provisioning_policy,
          revision=member.policy_revision, reason=reason, pending_jobs=pending, invalidated_jobs=invalidated)
    return pending
