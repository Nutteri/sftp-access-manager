"""Selected-root finding queue, evidence history and controlled decisions."""
from datetime import UTC, datetime
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import AwareDatetime, BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.api.control_center import Operations, Summary, Work, attention, operations
from sftp_access_manager.api.dependencies import get_current_principal, request_session
from sftp_access_manager.api.identity import Input
from sftp_access_manager.api.rbac_route_inventory import OVERVIEW_PERMISSIONS
from sftp_access_manager.core.findings import RANK, exception_invalid, identity, transition
from sftp_access_manager.core.health import Comparison
from sftp_access_manager.core.resource_health import resource_health
from sftp_access_manager.core.remediation import latest, stage
from sftp_access_manager.database.models import Finding, FindingEvent, Member, Principal, Responsibility, Team
from sftp_access_manager.identity.auth import now
from sftp_access_manager.identity.ownership import manages, resources as owned_resources
from sftp_access_manager.rbac.permissions import DRIFT_READ, INVENTORY_READ, ROOT_CONFIGURE

READ = (*OVERVIEW_PERMISSIONS, DRIFT_READ, INVENTORY_READ)


class Decision(Input):
    version: int = Field(ge=1)
    action: Literal["investigate", "reopen", "request_exception", "approve", "reject"]
    reason: str = Field(min_length=1, max_length=500, pattern=r"\S")
    expires_at: AwareDatetime | None = None


class Resource(BaseModel):
    owner: str
    count: int = 0
    first: str | None = None
    severity: str | None = None


class Overview(BaseModel):
    critical: int
    incomplete: int
    checked: int
    resources: dict[str, Resource]
    work: list[Work]
    operations: Operations


class Queue(BaseModel):
    overview: Overview | None = None
    total: int
    active: int
    exceptions: int
    affected: int
    items: list[Summary]


def utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value else None


def lookup(db: Session, identifier: str) -> Finding:
    item = db.scalar(select(Finding).where(Finding.root_id == db.info["root_id"], Finding.id == identifier))
    if not item:
        raise HTTPException(404, "Finding unavailable")
    return item


def summarize(item: Finding, current: Comparison | None, staffed: set[str]) -> Summary:
    row = Comparison.model_validate(item.comparison)
    active = bool(item.active_key)
    owner = current.owner if current else row.owner
    if active and (not current or owner not in staffed):
        owner = "Root administrators"
    return Summary(id=item.id, version=item.version, rule=item.rule,
                   state="open" if exception_invalid(item, current, now()) else item.state,
                   severity=item.severity, name=row.name, kind=row.kind, resource_id=row.resource_id,
                   property=row.property, owner=owner, previous_id=item.previous_id,
                   coverage=(current.coverage if current else "out of scope") if active else row.coverage,
                   first_seen=item.first_seen.replace(tzinfo=UTC), last_seen=item.last_seen.replace(tzinfo=UTC),
                   verified_at=utc(item.verified_at), resolved_at=utc(item.resolved_at), expires_at=utc(item.expires_at))


def staffed_teams(db: Session) -> set[str]:
    return set(db.scalars(select(Team.name).join(Member, Member.team_id == Team.id)
        .join(Principal, Principal.id == Member.principal_id).where(
            Principal.is_active.is_(True), Principal.deleted_at.is_(None))))


def register_findings(app: FastAPI) -> None:
    from sftp_access_manager.api.app import read_only_management_service, require_permission_scope

    def summary(db: Session, item: Finding, current: Comparison | None, staffed: set[str]) -> Summary:
        result = summarize(item, current, staffed)
        if item.state in {"executing", "awaiting_approval"}:
            result.state = stage(item, latest(db, item))
        return result

    def comparisons(db: Session) -> dict[str, Comparison]:
        report = resource_health(db, read_only_management_service(app, db), False)
        return {identity(c, rule): c for c in report.checks for rule in ("drift", "coverage")}

    @app.get("/findings")
    def list_findings(actor: Principal = Depends(get_current_principal), db: Session = request_session,
                      view: Literal["active", "open", "drift", "coverage", "reviews", "exceptions", "resolved", "all"] = "active",
                      search: str = Query("", max_length=255), resource_id: str | None = None,
                      severity: Literal["critical", "high", "medium"] | None = None,
                      overview: bool = False, offset: int = Query(0, ge=0), limit: int = Query(30, ge=1, le=100)) -> Queue:
        for permission in READ:
            require_permission_scope(db, actor, permission, db.info["root_path"])
        current, staffed = comparisons(db), staffed_teams(db)
        query = select(Finding).where(Finding.root_id == db.info["root_id"])
        if view not in {"resolved", "all"}:
            query = query.where(Finding.active_key.is_not(None))
        rows = [summary(db, f, current.get(f.identity), staffed) for f in db.scalars(query)]
        active = [r for r in rows if r.state != "resolved"]
        selected = [r for r in rows if (view == "all" or (view == "resolved") == (r.state == "resolved"))
                    and (view != "open" or r.state != "excepted")
                    and (view not in {"drift", "coverage"} or r.rule == view)
                    and (view != "reviews" or r.state in {"exception_requested", "awaiting_approval", "awaiting_verification"})
                    and (view != "exceptions" or r.state == "excepted")
                    and (not resource_id or resource_id == r.resource_id)
                    and (not severity or r.severity == severity)
                    and search.casefold() in " ".join((r.name, r.owner, r.property, r.state.replace("_", " "), r.state, r.kind)).casefold()]
        selected.sort(key=lambda r: (r.state == "resolved", r.state == "excepted", RANK[r.severity], r.first_seen, r.id))
        center = None
        if overview:
            checks = list({(c.kind, c.resource_id, c.property): c for c in current.values()}.values())
            owners = {(r.kind, r.resource_id): name for r, name in db.execute(
                select(Responsibility, Team.name).join(Team, Team.id == Responsibility.team_id)
                .where(Responsibility.root_id == db.info["root_id"], Team.root_id == db.info["root_id"]))
                if name in staffed}
            resources = {identifier: Resource(owner=owners.get((kind, identifier), "Root administrators"))
                         for kind, identifier in owned_resources(db)}
            for item in sorted(active, key=lambda r: (r.state == "excepted", RANK[r.severity], r.first_seen)):
                resource = resources.setdefault(item.resource_id, Resource(owner=item.owner))
                if not resource.count:
                    resource.first, resource.severity = item.id, item.severity
                resource.count += 1
            work = attention(db, actor)
            center = Overview(critical=sum(r.severity == "critical" and r.state != "excepted" for r in active),
                              incomplete=sum(c.coverage != "fresh" for c in checks), checked=len(checks),
                              resources=resources, work=work,
                              operations=operations(db, active, checks, work, getattr(app.state, "certificates", None),
                                                    datetime.now(UTC), staffed))
        return Queue(overview=center, total=len(selected), active=len(active), exceptions=sum(r.state == "excepted" for r in active),
                     affected=len({(r.kind, r.resource_id) for r in active}), items=selected[offset:offset+limit])

    @app.get("/findings/{identifier}")
    def finding_detail(identifier: str, actor: Principal = Depends(get_current_principal),
                       db: Session = request_session) -> dict[str, object]:
        for permission in READ:
            require_permission_scope(db, actor, permission, db.info["root_path"])
        item = lookup(db, identifier)
        current = comparisons(db).get(item.identity) if item.active_key else None
        row = summary(db, item, current, staffed_teams(db))
        job = latest(db, item)
        repair = None
        if job:
            repair = dict(job_id=job.id, status=job.status, requester=job.payload["requester"],
                          mine=job.payload["requester_id"] == actor.id, reason=job.payload["reason"],
                          reviewer=job.payload.get("reviewer"), digest=job.payload["digest"],
                          steps=job.payload["steps"], impact=job.payload["impact"])
        history = db.scalars(select(FindingEvent).where(FindingEvent.finding_id == item.id)
                             .order_by(FindingEvent.version.desc()))
        return dict(item=row, repair=repair, comparison=item.comparison, current=current, reason=item.reason,
                    manage=manages(db, actor), mine=actor.id == item.requester_id,
                    history=[dict(action=e.action, state=e.state, at=utc(e.at), actor=e.actor,
                                  version=e.version, details=e.details) for e in history])

    @app.post("/findings/{identifier}")
    def change_finding(identifier: str, decision: Decision, actor: Principal = Depends(get_current_principal),
                       db: Session = request_session) -> dict[str, int]:
        for permission in (*READ, ROOT_CONFIGURE):
            require_permission_scope(db, actor, permission, db.info["root_path"])
        item = lookup(db, identifier)
        if item.version != decision.version:
            raise HTTPException(409, "Evidence changed. Review the current version")
        deadline = decision.expires_at.astimezone(UTC).replace(tzinfo=None) if decision.expires_at else None
        try:
            transition(db, item, comparisons(db).get(item.identity), actor, decision.action, decision.reason, deadline)
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"version": item.version}
