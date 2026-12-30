"""Root responsibility register and independently reviewed transfers."""
from typing import Literal
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from sftp_access_manager.api.dependencies import get_current_principal, request_session
from sftp_access_manager.api.identity import Input
from sftp_access_manager.core.review_authority import authority
from sftp_access_manager.api.rbac_route_inventory import OVERVIEW_PERMISSIONS
from sftp_access_manager.database.models import AdministratorRoot, AuditEvent, LoginSession, Principal
from sftp_access_manager.database.models.ownership import Member, Responsibility, Team
from sftp_access_manager.identity.ownership import OwnershipDenied, manages, resources
from sftp_access_manager.rbac.permissions import ROOT_CONFIGURE


class TeamChange(Input):
    name: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_. -]{0,62}$")
    members: set[str] = Field(min_length=1)
    previous: set[str] | None = None


class Transfer(Input):
    kind: Literal["end user", "account", "folder", "role"]
    resource_id: str
    revision: int = Field(ge=0)
    action: Literal["request", "approve", "reject"]
    destination: str | None = None
    reason: str = Field(min_length=1, max_length=500, pattern=r"\S")


def administrators(db: Session) -> dict[str, str]:
    return {p.id: p.username for p in db.scalars(select(Principal)
            .join(AdministratorRoot, AdministratorRoot.principal_id == Principal.id)
            .where(AdministratorRoot.root_id == db.info["root_id"], Principal.is_active.is_(True),
                   Principal.deleted_at.is_(None)))}


def register_ownership(app: FastAPI) -> None:
    from sftp_access_manager.api.app import require_permission_scope

    @app.exception_handler(OwnershipDenied)
    def denied(request: Request, exc: OwnershipDenied) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=403)

    @app.get("/ownership")
    def ownership(actor: Principal = Depends(get_current_principal),
                  db: Session = request_session) -> dict[str, object]:
        for permission in OVERVIEW_PERMISSIONS:
            require_permission_scope(db, actor, permission, db.info["root_path"])
        admin = manages(db, actor)
        eligible = administrators(db)
        members = list(db.scalars(select(Member)))
        teams = []
        for team in db.scalars(select(Team).order_by(Team.name)):
            ids = sorted(m.principal_id for m in members if m.team_id == team.id)
            teams.append(dict(id=team.id, name=team.name, members=ids if admin else [],
                              selectable=admin or actor.id in ids, gap=not any(i in eligible for i in ids)))
        rows = {(r.kind, r.resource_id): r for r in db.scalars(select(Responsibility))}
        items = []
        for key, name in sorted(resources(db).items(), key=lambda pair: (pair[0][0], pair[1])):
            row = rows.get(key)
            items.append(dict(kind=key[0], resource_id=key[1], name=name,
                              team=row.team_id if row else None, revision=row.revision if row else 0,
                              pending=bool(row and row.requester), mine=bool(row and row.requester == actor.id),
                              destination=row.destination if row else None,
                              requester=eligible.get(row.requester) if admin and row and row.requester else None,
                              reason=row.reason if admin and row else None))
        return dict(root=db.info["root_id"], manage=admin, administrators=eligible if admin else {},
                    teams=teams, items=items)

    @app.put("/ownership/teams")
    def save_team(change: TeamChange, request: Request, actor: Principal = Depends(get_current_principal),
                  db: Session = request_session) -> dict[str, str]:
        require_permission_scope(db, actor, ROOT_CONFIGURE, db.info["root_path"])
        name = change.name.strip()
        if name.lower() == "root administrators" or not change.members <= administrators(db).keys():
            raise HTTPException(422, "Choose a distinct name and active administrators in this root")
        team = next((t for t in db.scalars(select(Team)) if t.name.lower() == name.lower()), None)
        if (team is None) != (change.previous is None):
            raise HTTPException(409, "Team changed. Refresh and review membership")
        if not team:
            team = Team(name=name)
            db.add(team)
            db.flush()
        existing = {m.principal_id: m for m in db.scalars(select(Member).where(Member.team_id == team.id))}
        if set(existing) != (change.previous or set()):
            raise HTTPException(409, "Membership changed. Refresh and review")
        # The editor already has root-wide authority. Preserve only this editing session.
        changed = existing.keys() ^ change.members
        if changed:
            from sftp_access_manager.identity.delegation import renew
            for member in db.scalars(select(Principal).where(Principal.id.in_(changed))):
                renew(db, member, db.info["root_path"])
            db.execute(delete(LoginSession).where(LoginSession.principal_id.in_(changed),
                                                   LoginSession.digest != request.state.login.digest))
        for identifier in existing.keys() - change.members:
            db.delete(existing[identifier])
        for identifier in change.members - existing.keys():
            db.add(Member(team_id=team.id, principal_id=identifier))
        db.add(AuditEvent(actor=actor.username, action="ownership.team", target_type="team", target_id=team.id,
                          result="success", details=dict(actor_id=actor.id, name=name, before=sorted(existing), after=sorted(change.members))))
        db.flush()
        return {"id": team.id}

    @app.post("/ownership/transfers")
    def transfer(change: Transfer, actor: Principal = Depends(get_current_principal),
                 db: Session = request_session) -> dict[str, int]:
        require_permission_scope(db, actor, ROOT_CONFIGURE, db.info["root_path"])
        key = (change.kind, change.resource_id)
        name = resources(db).get(key)
        if not name:
            raise HTTPException(404, "Resource unavailable")
        row = db.get(Responsibility, (db.info["root_id"], *key))
        if (row.revision if row else 0) != change.revision:
            raise HTTPException(409, "Ownership changed. Refresh before continuing")
        if not row:
            row = Responsibility(kind=key[0], resource_id=key[1])
            db.add(row)
        before = row.team_id
        names = {team.id: team.name for team in db.scalars(select(Team))}
        eligible = administrators(db)
        if change.action == "request":
            if row.requester or before == change.destination:
                raise HTTPException(409, "Transfer pending or destination unchanged")
            row.requester, row.destination, row.reason = actor.id, change.destination, change.reason
        elif not row.requester or row.destination != change.destination:
            raise HTTPException(409, "Review the current transfer")
        elif change.action == "approve":
            requester = db.get(Principal, row.requester)
            if (not requester or row.requester == actor.id or row.requester not in eligible
                    or not manages(db, requester)):
                raise HTTPException(403, "Two distinct active administrators required")
            original = db.scalar(select(AuditEvent).where(
                AuditEvent.action == "ownership.request", AuditEvent.target_type == key[0],
                AuditEvent.target_id == key[1]).order_by(AuditEvent.timestamp.desc()).limit(1))
            if (not original or original.details.get("actor_id") != requester.id
                    or original.details.get("authority") != authority(db, requester.id, ROOT_CONFIGURE)):
                raise HTTPException(409, "Requester authority changed. Reject and request a new transfer")
            row.team_id = row.destination
        if change.action != "reject" and row.destination is not None:
            if not any(i in eligible for i in db.scalars(select(Member.principal_id)
                       .where(Member.team_id == row.destination))):
                raise HTTPException(422, "Destination needs active members in this root")
        db.add(AuditEvent(actor=actor.username, action="ownership." + change.action, target_type=key[0],
                          target_id=key[1], result="success", details=dict(actor_id=actor.id, resource=name, source=before,
                          source_name=names.get(before, "Root administrators") if before else "Root administrators",
                          destination_name=names.get(row.destination) if row.destination else "Root administrators",
                          destination=row.destination, requester=row.requester, reason=change.reason,
                          authority=authority(db, actor.id, ROOT_CONFIGURE),
                          revision=change.revision, request_reason=row.reason)))
        if change.action != "request":
            row.requester = row.destination = row.reason = None
        db.flush()
        return {"revision": row.revision}
