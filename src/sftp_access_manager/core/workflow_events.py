"""Workflow-oriented projections over authoritative audit events."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

from sftp_access_manager.core.readiness import job_action_affects_user
from sftp_access_manager.database.models import AuditEvent, JobAction, User


class WorkflowEventType(StrEnum):
    """Stable workflow event identifiers exposed to admin UX clients."""

    WORKFLOW_RECONCILE_JOB_CREATED = "workflow_reconcile_job_created"
    WORKFLOW_BULK_RECONCILE_JOB_CREATED = "workflow_bulk_reconcile_job_created"
    JOB_ACTION_APPROVED = "job_action_approved"
    JOB_ACTION_REAPPROVED = "job_action_reapproved"
    WORKER_ACTION_APPLIED = "worker_action_applied"
    WORKER_ACTION_FAILED = "worker_action_failed"


AUDIT_TO_WORKFLOW_EVENT_TYPE = {
    "workflow_reconcile_job_created": WorkflowEventType.WORKFLOW_RECONCILE_JOB_CREATED,
    "workflow_bulk_reconcile_job_created": WorkflowEventType.WORKFLOW_BULK_RECONCILE_JOB_CREATED,
    "apply_approval_recorded": WorkflowEventType.JOB_ACTION_APPROVED,
    "apply_approval_changed": WorkflowEventType.JOB_ACTION_REAPPROVED,
    "apply_action_applied": WorkflowEventType.WORKER_ACTION_APPLIED,
    "apply_action_failed": WorkflowEventType.WORKER_ACTION_FAILED,
}


@dataclass(frozen=True, slots=True)
class WorkflowEvent:
    """One workflow-oriented audit timeline entry for a managed user."""

    timestamp: datetime
    event_type: WorkflowEventType
    actor: str
    user_id: str
    username: str
    job_id: str | None
    action_id: str | None
    status: str | None
    details: dict[str, Any]
    source: str = "audit"


@dataclass(frozen=True, slots=True)
class UserWorkflowTimeline:
    """User-scoped workflow event timeline, ordered newest-first."""

    user_id: str
    username: str
    event_count: int
    latest_event: datetime | None
    events: tuple[WorkflowEvent, ...]


def workflow_timeline_for_user(
    user: User,
    *,
    audit_events: list[AuditEvent],
    job_actions: list[JobAction],
    event_type: WorkflowEventType | None = None,
    job_id: str | None = None,
) -> UserWorkflowTimeline:
    """Return a newest-first workflow timeline for one managed user."""
    projected: list[tuple[int, WorkflowEvent]] = []
    for index, audit_event in enumerate(audit_events):
        event = project_workflow_audit_event(user, audit_event, job_actions=job_actions)
        if (
            event is not None
            and (event_type is None or event.event_type is event_type)
            and (job_id is None or event.job_id == job_id)
        ):
            projected.append((index, event))
    ordered = tuple(
        event
        for _index, event in sorted(
            projected,
            key=lambda item: (item[1].timestamp, item[0]),
            reverse=True,
        )
    )
    return UserWorkflowTimeline(
        user_id=user.id,
        username=user.username,
        event_count=len(ordered),
        latest_event=None if not ordered else ordered[0].timestamp,
        events=ordered,
    )


def workflow_event_type_from_value(value: str | None) -> WorkflowEventType | None:
    """Parse an optional API filter value into a workflow event type."""
    if value is None:
        return None
    try:
        return WorkflowEventType(value)
    except ValueError as exc:
        raise ValueError(f"unsupported workflow event type: {value}") from exc


def project_workflow_audit_event(
    user: User,
    audit_event: AuditEvent,
    *,
    job_actions: list[JobAction],
) -> WorkflowEvent | None:
    """Project one authoritative audit event into a user workflow event if relevant."""
    event_type = AUDIT_TO_WORKFLOW_EVENT_TYPE.get(audit_event.action)
    if event_type is None:
        return None
    if event_type is WorkflowEventType.WORKFLOW_RECONCILE_JOB_CREATED:
        return workflow_reconcile_job_created_event(user, audit_event, event_type)
    if event_type is WorkflowEventType.WORKFLOW_BULK_RECONCILE_JOB_CREATED:
        return workflow_bulk_reconcile_job_created_event(user, audit_event, event_type)
    return job_action_workflow_event(user, audit_event, event_type, job_actions=job_actions)


def workflow_reconcile_job_created_event(
    user: User,
    audit_event: AuditEvent,
    event_type: WorkflowEventType,
) -> WorkflowEvent | None:
    """Project a workflow-created reconcile job audit event."""
    if audit_event.target_type != "user" or audit_event.target_id != user.id:
        return None
    job_id = audit_event.metadata_json.get("job_id")
    return WorkflowEvent(
        timestamp=audit_event.timestamp,
        event_type=event_type,
        actor=audit_event.actor,
        user_id=user.id,
        username=str(audit_event.metadata_json.get("username") or user.username),
        job_id=job_id if isinstance(job_id, str) else None,
        action_id=None,
        status=audit_event.result,
        details=event_details(audit_event),
    )


def workflow_bulk_reconcile_job_created_event(
    user: User,
    audit_event: AuditEvent,
    event_type: WorkflowEventType,
) -> WorkflowEvent | None:
    """Project a bulk workflow-created reconcile job audit event."""
    user_ids = audit_event.metadata_json.get("user_ids")
    if not isinstance(user_ids, list) or user.id not in user_ids:
        return None
    job_id = audit_event.metadata_json.get("job_id") or audit_event.target_id
    return WorkflowEvent(
        timestamp=audit_event.timestamp,
        event_type=event_type,
        actor=audit_event.actor,
        user_id=user.id,
        username=user.username,
        job_id=job_id if isinstance(job_id, str) else None,
        action_id=None,
        status=audit_event.result,
        details=event_details(audit_event),
    )


def job_action_workflow_event(
    user: User,
    audit_event: AuditEvent,
    event_type: WorkflowEventType,
    *,
    job_actions: list[JobAction],
) -> WorkflowEvent | None:
    """Project a planned-action audit event by correlating action hash to JobAction."""
    action_hash = audit_event.metadata_json.get("action_hash") or audit_event.target_id
    if not isinstance(action_hash, str):
        return None
    job_action = next(
        (
            action
            for action in job_actions
            if action.planned_action_hash == action_hash and job_action_affects_user(action, user)
        ),
        None,
    )
    if job_action is None:
        return None
    return WorkflowEvent(
        timestamp=audit_event.timestamp,
        event_type=event_type,
        actor=audit_event.actor,
        user_id=user.id,
        username=user.username,
        job_id=job_action.job_id,
        action_id=job_action.id,
        status=audit_event.result,
        details=event_details(audit_event),
    )


def event_details(audit_event: AuditEvent) -> dict[str, Any]:
    """Return structured audit detail without changing authoritative storage."""
    return {
        "audit_event_id": audit_event.id,
        "audit_action": audit_event.action,
        "message": audit_event.message,
        "metadata": audit_event.metadata_json,
        "details": audit_event.details,
    }
