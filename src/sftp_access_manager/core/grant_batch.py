"""One reviewed transaction per selection and one job per affected role and folder."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import json
from uuid import uuid4

from sqlalchemy.orm import Session

from sftp_access_manager.audit.event_store import AuditEventStore
from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.grant_lifecycle import GrantConflict, GrantImpact, change_grant, preview_grant
from sftp_access_manager.database.models import Job, PermissionGrant
from sftp_access_manager.database.repositories import AuditEventRepository, PermissionGrantRepository


@dataclass(frozen=True, slots=True)
class PairReview:
    grants: tuple[PermissionGrant, ...]
    impact: GrantImpact


@dataclass(frozen=True, slots=True)
class BatchReview:
    pairs: tuple[PairReview, ...]
    token: str


def grouped(grants: list[PermissionGrant]) -> list[tuple[PermissionGrant, ...]]:
    pairs: dict[tuple[str, str], list[PermissionGrant]] = defaultdict(list)
    for grant in grants:
        pairs[grant.role_id, grant.folder_id].append(grant)
    return [tuple(pairs[key]) for key in sorted(pairs)]


def review_batch(
    session: Session, inventory: ReadOnlyManagementService, grants: list[PermissionGrant],
    actor: str, deadline: datetime | None,
) -> BatchReview:
    if deadline and deadline <= datetime.now(UTC):
        raise GrantConflict("Choose a future expiration time")
    if not grants or any(not g.access_enabled for g in grants):
        raise GrantConflict("Only active grants can be revoked")
    if deadline and any(g.expiry_utc for g in grants):
        raise GrantConflict("Cancel the existing schedule before setting another deadline")
    selected = frozenset(g.id for g in grants)
    pairs = tuple(
        PairReview(group, preview_grant(
            session, inventory, group[0], "disable", None, actor, excluded=selected, as_of=deadline,
        ))
        for group in grouped(grants)
    )
    snapshot = [
        actor, str(deadline), sorted((g.id, g.updated_at.isoformat()) for g in grants),
        [p.impact.token for p in pairs],
    ]
    token = hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()
    return BatchReview(pairs, token)


def schedule_grants(
    session: Session, grants: list[PermissionGrant], deadline: datetime | None,
    actor: str, reason: str, batch_id: str,
) -> None:
    audit = AuditLogger(AuditEventStore(AuditEventRepository(session)))
    now = datetime.now(UTC)
    if deadline and deadline <= now:
        raise GrantConflict("The requested expiration time has passed")
    for grant in grants:
        previous = grant.expiry_utc
        if not grant.access_enabled or (previous is None) == (deadline is None):
            raise GrantConflict("Schedule changed or grant expired. Refresh the grant list.")
        grant.expires_at = deadline
        grant.scheduled_by = actor if deadline else None
        grant.schedule_reason = reason if deadline else None
        audit.log(
            actor=actor, action="grant_scheduled" if deadline else "grant_schedule_cancelled",
            target_type="permission_grant", target_id=grant.id, result="recorded",
            metadata={"batch_id": batch_id, "reason": reason, "path": grant.folder.path,
                      "role_id": grant.role_id, "previous_expiry": previous.isoformat() if previous else None,
                      "expires_at": deadline.isoformat() if deadline else None},
        )
    session.flush()


def disable_pairs(
    session: Session, inventory: ReadOnlyManagementService, grants: list[PermissionGrant],
    *, actor: str, reason: str, batch_id: str, review: BatchReview | None = None,
) -> list[Job]:
    repo = PermissionGrantRepository(session)
    audit = AuditLogger(AuditEventStore(AuditEventRepository(session)))
    groups = grouped(grants)
    impacts = {p.grants[0].id: p.impact for p in review.pairs} if review else {}
    operation = "bulk_disable" if review else "expire"
    if not review and session.info.get("root_id"):
        selected = frozenset(g.id for g in grants)
        impacts = {group[0].id: preview_grant(session, inventory, group[0], "disable", None,
                                             actor, excluded=selected) for group in groups}
    history = {
        g.id: {"scheduled_by": g.scheduled_by, "schedule_reason": g.schedule_reason,
               "expires_at": g.expiry_utc.isoformat() if g.expiry_utc else None}
        for g in grants
    }
    for g in grants:
        repo.set_enabled(g, False, actor=actor, reason=reason if review else g.schedule_reason or reason)
    jobs: list[Job] = []
    for group in groups:
        first = group[0]
        job = change_grant(
            session, inventory, role=first.role, folder=first.folder, actor=actor, reason=reason,
            operation=operation, review=impacts.get(first.id), batch_id=batch_id,
            grant_ids=tuple(g.id for g in group),
        )
        jobs.append(job)
        for g in group:
            audit.log(
                actor=actor, action="grant_expired" if not review else "grant_disable",
                target_type="permission_grant", target_id=g.id, result="recorded",
                metadata={**history[g.id], "batch_id": batch_id, "job_id": job.id,
                          "reason": g.disable_reason, "permission": g.permission.value,
                          "path": g.folder.path, "role_id": g.role_id},
            )
    return jobs


def expire_due(session: Session, inventory: ReadOnlyManagementService, limit: int = 100) -> int:
    """Recheck the deadline under lock so concurrent cancellation or another worker wins safely."""
    repo = PermissionGrantRepository(session)
    now = datetime.now(UTC)
    ids = repo.due_ids(now, limit)
    if not ids:
        return 0
    due = [g for g in repo.lock_many(ids) if g.enabled and g.expiry_utc and g.expiry_utc <= now]
    if due:
        disable_pairs(session, inventory, due, actor="grant-expiry-worker",
                      reason="Scheduled grant expiration", batch_id=str(uuid4()))
    return len(due)
