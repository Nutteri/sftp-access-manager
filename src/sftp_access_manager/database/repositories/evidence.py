"""Root-scoped audit search. Apply every filter before ordering and slicing."""
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.orm import Session
from sqlalchemy.sql import ColumnElement

from sftp_access_manager.database.models import AuditEvent

View = Literal["All events", "Access", "Configuration", "Administrative"]


@dataclass(frozen=True)
class EvidencePage:
    events: list[AuditEvent]
    counts: dict[str, int]
    actors: list[str]
    actions: list[str]


def category() -> ColumnElement[str]:
    action = func.lower(AuditEvent.action)
    administrative = ("administrator", "administrative_user", "ownership", "delegation", "superuser",
                      "login", "logout", "password", "session", "auth.", "approval", "independent_review",
                      "rbac.", "approve", "rejected", "decision", "exception", "job_cancel", "job_retire", "job_withdraw",
                      "job_reject", "finding.approve", "finding.reject", "end_user")
    access = ("entitlement", "membership", "assignment.", "grant", "access_request", "portal", "credential", "ssh_key",
              "authorized_key", "key_remove", "acl_", "filesystem_access", "user_role", "role_assignment",
              "expiry_removal", "key_revok", "key_rotat")
    return case(
        (action.in_(("access_request_defaults_updated", "end_user_policy_changed")), "Configuration"),
        (or_(AuditEvent.target_type.in_(("principal", "team")),
             *(action.contains(word, autoescape=True) for word in administrative)), "Administrative"),
        (or_(AuditEvent.target_type.in_(("entitlement", "permission_grant", "access_request", "authorized_key",
                                        "portal_key", "grant")),
             *(action.contains(word, autoescape=True) for word in access)), "Access"),
        else_="Configuration")


def page(db: Session, view: View, actor: str, action: str, resource: str, outcome: str,
         start: datetime | None, end: datetime | None, offset: int, limit: int,
         identifiers: set[str] | None) -> EvidencePage:
    scope = AuditEvent.root_id == db.info["root_id"]
    filters: list[ColumnElement[bool]] = [scope]
    if identifiers is not None:
        filters.append(AuditEvent.id.in_(identifiers))
    if actor:
        filters.append(AuditEvent.actor == actor)
    if action:
        filters.append(AuditEvent.action == action)
    if outcome:
        filters.append(AuditEvent.result == outcome)
    if start:
        filters.append(AuditEvent.timestamp >= start)
    if end:
        filters.append(AuditEvent.timestamp < end)
    if resource.strip():
        filters.append(or_(*(cast(field, String).icontains(resource.strip(), autoescape=True)
                             for field in (AuditEvent.target_type, AuditEvent.target_id, AuditEvent.message,
                                           AuditEvent.metadata_json, AuditEvent.details))))
    group = category().label("category")
    counts = {key: count for key, count in db.execute(
        select(group, func.count()).where(*filters).group_by("category"))}
    counts["All events"] = sum(counts.values())
    if view != "All events":
        filters.append(group == view)
    rows = db.scalars(select(AuditEvent).where(*filters).order_by(
        AuditEvent.timestamp.desc(), AuditEvent.created_at.desc(), AuditEvent.id.desc()).offset(offset).limit(limit))
    actors = db.scalars(select(AuditEvent.actor).where(scope).distinct().order_by(AuditEvent.actor))
    actions = db.scalars(select(AuditEvent.action).where(scope).distinct().order_by(AuditEvent.action))
    return EvidencePage(list(rows), counts, list(actors), list(actions))
