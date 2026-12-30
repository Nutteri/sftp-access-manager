"""Contextual repair operations. Execution stays in the approved worker."""
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException
from pydantic import Field
from sqlalchemy.orm import Session

from sftp_access_manager.api.dependencies import get_current_principal, request_session
from sftp_access_manager.api.findings import READ, lookup
from sftp_access_manager.api.identity import Input
from sftp_access_manager.core.application_services import ReadOnlyManagementError
from sftp_access_manager.core.apply import deserialize_planned_action, planned_action_hash
from sftp_access_manager.core.findings import event, ingest
from sftp_access_manager.core.job_lifecycle import decide, lock_review
from sftp_access_manager.core.membership_repair import legacy_cancellation
from sftp_access_manager.core.remediation import Proposal, authorized, latest, propose, stage, submit
from sftp_access_manager.core.resource_health import resource_health
from sftp_access_manager.database.models import Finding, Principal
from sftp_access_manager.rbac.permissions import FILESYSTEM_ACCESS_VERIFY, JOB_APPROVE, JOB_CREATE, RECONCILE_PLAN_READ, ROOT_CONFIGURE


class Version(Input):
    version: int = Field(ge=1)


class Submission(Version):
    digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    reason: str = Field(min_length=1, max_length=500, pattern=r"\S")


class Review(Submission):
    job_id: str
    decision: Literal["approve", "reject", "cancel", "retire"]


def register_repairs(app: FastAPI) -> None:
    from sftp_access_manager.api.app import (
        approve_job_action_metadata, read_only_management_service, require_job_action_approval,
        require_permission_scope,
    )

    def plan(db: Session, item: Finding, version: int) -> Proposal:
        if item.version != version:
            raise HTTPException(409, "Evidence changed. Reload and review")
        try:
            return propose(db, read_only_management_service(app, db), item)
        except ReadOnlyManagementError as exc:
            raise HTTPException(503, "Inventory unavailable. Investigate collection before retrying") from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/findings/{identifier}/preview")
    def preview_repair(identifier: str, payload: Version, actor: Principal = Depends(get_current_principal),
                       db: Session = request_session) -> dict[str, object]:
        for permission in (*READ, RECONCILE_PLAN_READ):
            require_permission_scope(db, actor, permission, db.info["root_path"])
        item = lookup(db, identifier)
        proposal = plan(db, item, payload.version)
        return dict(version=item.version, digest=proposal.digest, impact=proposal.impact,
                    steps=[a.description for a in proposal.actions], owner=item.comparison["owner"])

    @app.post("/findings/{identifier}/reconcile")
    def submit_repair(identifier: str, payload: Submission, actor: Principal = Depends(get_current_principal),
                      db: Session = request_session) -> dict[str, str]:
        for permission in (*READ, RECONCILE_PLAN_READ, ROOT_CONFIGURE, JOB_CREATE):
            require_permission_scope(db, actor, permission, db.info["root_path"])
        item = lookup(db, identifier)
        job = latest(db, item)
        if (job and job.payload.get("finding_version") == payload.version
                and job.payload.get("digest") == payload.digest and job.payload.get("requester_id") == actor.id
                and job.payload.get("reason") == payload.reason):
            return {"job_id": job.id}
        if item.state not in {"open", "investigating"}:
            raise HTTPException(409, "Review the existing workflow first")
        proposal = plan(db, item, payload.version)
        if proposal.digest != payload.digest:
            raise HTTPException(409, "Plan changed. Preview again")
        try:
            job = submit(db, item, actor, proposal, payload.reason)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"job_id": job.id}

    @app.post("/findings/{identifier}/review")
    def review_repair(identifier: str, payload: Review, actor: Principal = Depends(get_current_principal),
                      db: Session = request_session) -> dict[str, str]:
        for permission in (*READ, RECONCILE_PLAN_READ, ROOT_CONFIGURE, JOB_APPROVE):
            require_permission_scope(db, actor, permission, db.info["root_path"])
        item = lookup(db, identifier)
        job = latest(db, item)
        if (not job or job.id != payload.job_id or item.version != payload.version
                or job.payload.get("digest") != payload.digest):
            raise HTTPException(409, "Review the latest plan")
        actions = lock_review(db, job)
        if payload.decision != "cancel" or not legacy_cancellation(db, item, job, actions, actor.id):
            for action in actions:
                require_job_action_approval(db, actor, action)
        if not actions:
            raise HTTPException(409, "Missing actions")
        decision = payload.decision
        if decision == "approve":
            if item.state != "awaiting_approval" or job.status != "pending":
                raise HTTPException(409, "Plan is no longer awaiting approval")
            requester = db.get(Principal, job.payload["requester_id"])
            if not requester or requester.id == actor.id or not authorized(db, requester, JOB_CREATE):
                raise HTTPException(403, "Another active root administrator must approve")
            proposal = plan(db, item, payload.version)
            hashes = [planned_action_hash(deserialize_planned_action(a.action)) for a in actions]
            if (proposal.digest != payload.digest or hashes != job.payload["hashes"]
                    or hashes != [planned_action_hash(a) for a in proposal.actions]
                    or job.payload.get("steps") != [a.description for a in proposal.actions]
                    or job.payload.get("impact") != proposal.impact
                    or hashes != [a.planned_action_hash for a in actions]
                    or any(a.approved or a.execution_attempts or a.apply_status != "pending" for a in actions)):
                raise HTTPException(409, "Repair changed. Reject this plan and review again")
            from sftp_access_manager.core.review_authority import ReviewDenied, validate_submission
            try:
                validate_submission(db, job, actor.id)
            except ReviewDenied as exc:
                raise HTTPException(409, str(exc)) from exc
            for action in actions:
                approve_job_action_metadata(db, job_id=job.id, action_id=action.id, approved_by=actor.username,
                                            reason=payload.reason, reviewed_repair=True)
            job.payload = {**job.payload, "reviewer_id": actor.id, "reviewer": actor.username}
            item.state = "executing"
        else:
            if not item.active_key or item.state not in {"awaiting_approval", "executing", "open"}:
                raise HTTPException(409, "Review the current finding state")
            try:
                decide(db, job, actions, actor=actor.username, decision=decision, reason=payload.reason,
                       action_id=actions[0].id if decision == "reject" else None)
            except ValueError as exc:
                raise HTTPException(409, str(exc)) from exc
            item.state = "open"
        event(db, item, "repair_" + decision, actor, payload.reason, job_id=job.id)
        return {"state": item.state}

    @app.post("/findings/{identifier}/verify")
    def verify_repair(identifier: str, payload: Version, actor: Principal = Depends(get_current_principal),
                      db: Session = request_session) -> dict[str, str]:
        for permission in (*READ, FILESYSTEM_ACCESS_VERIFY):
            require_permission_scope(db, actor, permission, db.info["root_path"])
        item = lookup(db, identifier)
        if item.version != payload.version or stage(item, latest(db, item)) != "awaiting_verification":
            raise HTTPException(409, "Review current execution status before verification")
        service = read_only_management_service(app, db)
        report = resource_health(db, service, True)
        ingest(db, report, actor, service)
        return {"state": stage(item, latest(db, item))}
