"""Bind one onboarding decision to the exact submitted job and its ordered actions."""
from collections.abc import Sequence
from datetime import UTC, datetime
from hashlib import sha256
import json
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.audit.event_store import AuditEventStore
from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.core.apply import (
    ApplyService, canonical_action_kind, deserialize_planned_action, planned_action_hash,
)
from sftp_access_manager.core.job_lifecycle import DecisionConflict, decide
from sftp_access_manager.core.models import ActionKind
from sftp_access_manager.core.onboarding_guard import check_onboarding
from sftp_access_manager.database.models import AccessRequest, AuditEvent, Job, JobAction, Principal
from sftp_access_manager.database.repositories import AuditEventRepository, JobActionRepository

KINDS = frozenset({
    ActionKind.CREATE_USER, ActionKind.CREATE_GROUP, ActionKind.CREATE_DIRECTORY,
    ActionKind.SET_ACL, ActionKind.SET_DEFAULT_ACL, ActionKind.ADD_GROUP_MEMBERSHIP,
})
Decision = Literal["approve", "reject"]


def fingerprint(item: AccessRequest, job: Job, actions: Sequence[JobAction], review: dict[str, object]) -> str:
    payload = {k: v for k, v in job.payload.items() if k not in {"approval_digest", "submission_digest", "review_digest"}}
    records = [(a.id, a.action_index, a.action_kind, a.canonical_action_kind, a.planned_action_hash,
                a.action, a.managed_root, a.resource_scope, a.resource_type, a.resource_id) for a in actions]
    identity = (item.id, item.root_id, item.requester_id, item.version, item.intent, item.submitted_digest)
    data = ["onboarding-v1", identity, job.id, payload, review, records]
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def review_request(db: Session, job: Job, actions: list[JobAction]) -> dict[str, object]:
    root = db.info["root_path"]
    if (job.kind != "reconcile" or job.dry_run or job.status != "pending" or not actions
            or job.root_id != db.info["root_id"] or job.payload.get("managed_root") != root
            or job.payload.get("workflow") != "access_request" or not job.payload.get("approval_digest")
            or "request_decision" in job.result):
        raise DecisionConflict("This job is unavailable for request approval")
    item = db.scalar(select(AccessRequest).where(
        AccessRequest.id == job.payload.get("access_request_id"), AccessRequest.provisioning_job_id == job.id,
        AccessRequest.root_id == job.root_id, AccessRequest.status == "submitted").with_for_update())
    if not item or item.submitted_digest != job.payload.get("digest"):
        raise DecisionConflict("The submitted request is unavailable")
    event = db.scalar(select(AuditEvent).where(
        AuditEvent.action == "access_request_submitted", AuditEvent.target_type == "access_request",
        AuditEvent.target_id == item.id, AuditEvent.root_id == item.root_id))
    review = event.details.get("review") if event else None
    if not event or not isinstance(review, dict):
        raise DecisionConflict("No original submission record")
    digest = fingerprint(item, job, actions, review)
    if digest != job.payload["approval_digest"] or digest != event.details.get("approval_digest"):
        raise DecisionConflict("The submitted action list has changed")
    for index, record in enumerate(actions):
        if (record.job_id != job.id or record.action_index != index or record.managed_root != root
                or not record.resource_scope or record.lifecycle_closed or not record.approval_required
                or record.approved or record.approved_by or record.approved_at or record.execution_attempts
                or record.applied_at or record.apply_status != "pending"):
            raise DecisionConflict("Only untouched plans can be reviewed together")
        action = deserialize_planned_action(record.action)
        if (action.destructive or canonical_action_kind(action) not in KINDS
                or planned_action_hash(action) != record.planned_action_hash):
            raise DecisionConflict("Unexpected or changed action")
    check_onboarding(db, job, actions[0])
    return {"digest": digest, "request_id": item.id, "requester": event.actor, "review": review,
            "actions": [{"id": a.id, "description": a.action["description"]} for a in actions]}


def record_decision(db: Session, job: Job, actions: list[JobAction], actor: Principal,
                    decision: Decision, reason: str, digest: str, action_count: int) -> dict[str, object]:
    """The caller locks and authorizes the entire job before entering this transaction."""
    current = review_request(db, job, actions)
    reason = reason.strip()
    if digest != current["digest"] or action_count != len(actions) or not reason:
        raise DecisionConflict("Review the current request and provide a reason")
    if decision == "reject":
        decide(db, job, actions, actor=actor.username, decision="reject", reason=reason, action_id=actions[0].id)
    elif decision == "approve":
        from sftp_access_manager.core.review_authority import attest
        attest(db, job, actions, actor)
        repository = JobActionRepository(db)
        approvals = ApplyService(executor=object(), managed_roots=(db.info["root_path"],),
                                 real_execution_enabled=False,
                                 audit=AuditLogger(AuditEventStore(AuditEventRepository(db))))
        for action in actions:
            approvals.approve_persistent_action(action, repository=repository, approved_by=actor.username,
                                               approval_reason=reason)
    else:
        raise DecisionConflict("Unknown decision")
    result = {"decision": decision, "actor": actor.username, "reason": reason, "digest": digest,
              "at": datetime.now(UTC).isoformat(), "action_count": len(actions)}
    job.result = {**job.result, "request_decision": result}
    event_name = "access_request_approved" if decision == "approve" else "access_request_rejected"
    db.add(AuditEvent(actor=actor.username, action=event_name,
                      target_type="access_request", target_id=str(current["request_id"]), result="success",
                      details={**result, "actor_id": actor.id, "job_id": job.id,
                               "actions": [{"id": a.id, "hash": a.planned_action_hash} for a in actions]}))
    return result
