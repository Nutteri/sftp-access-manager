"""Login, self-service password change and superuser delegation."""
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from sftp_access_manager.api.dependencies import COOKIE, authenticated, csrf, request_session, superuser
from sftp_access_manager.database.models import DbPrincipalType, PasswordCredential, Principal
from sftp_access_manager.database.repositories import PrincipalRepository
from sftp_access_manager.identity.auth import audit, authenticate, invalidate, matches, set_password, now, reset_login
from sftp_access_manager.identity.protection import restrictions, totals
from sftp_access_manager.database.models.identity import LoginDenials
from sftp_access_manager.database.models import AuditEvent
from sftp_access_manager.identity.boundary import BoundaryViolation
from sftp_access_manager.identity.delegation import Grant, StaleDelegation, snapshot
from sftp_access_manager.database.models.ownership import Team
from sftp_access_manager.identity.provisioning import delegate, roots_for


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ResetRestrictions(Input):
    reason: str = Field(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f\x7f]+$")


def unlock(db: Session, actor: Principal, person: Principal, payload: ResetRestrictions) -> None:
    try:
        reset_login(db, actor, person, payload.reason)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    db.commit()


class Login(Input):
    username: str = Field(min_length=1, max_length=255)
    password: SecretStr = Field(max_length=256)
    plane: Literal["management", "portal"]


class NewPassword(Input):
    password: SecretStr = Field(max_length=256)


class Change(NewPassword):
    current_password: SecretStr = Field(max_length=256)


class Assignment(Input):
    root_id: str
    role: str
    team_ids: list[str] = Field(default_factory=list, max_length=256)


class Roots(Input):
    root_ids: list[str] = Field(min_length=1, max_length=256)
    assignments: list[Assignment] | None = Field(default=None, max_length=256)
    version: str | None = None

    def grants(self) -> list[Grant] | None:
        if self.assignments is None:
            return None
        return [Grant(a.root_id, a.role, tuple(sorted(a.team_ids))) for a in self.assignments]


class CreateAdmin(Roots, NewPassword):
    username: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,254}$")


class RootInfo(BaseModel):
    id: str
    path: str


class Profile(BaseModel):
    restrictions: dict[str, str] = {}
    last_login: str | None = None
    id: str
    username: str
    principal_type: str
    is_active: bool
    roots: list[RootInfo]
    assignments: list[Assignment] = []
    version: str | None = None
    teams: dict[str, dict[str, str]] = {}


class SessionInfo(Profile):
    must_change: bool
    csrf_token: str


def profile(db: Session, actor: Principal, restricted: bool = False) -> Profile:
    grants, version = (snapshot(db, actor) if not restricted and
                       actor.principal_type == DbPrincipalType.ADMINISTRATIVE_USER else ([], None))
    teams: dict[str, dict[str, str]] = {}
    if not restricted and actor.principal_type == DbPrincipalType.SUPERUSER:
        for team in db.scalars(select(Team).order_by(Team.name)):
            teams.setdefault(team.root_id, {})[team.id] = team.name
    return Profile(restrictions=restrictions(db.get(PasswordCredential, actor.id), now()),
                   last_login=actor.last_login_at.isoformat() + "Z" if actor.last_login_at else None,
                   assignments=[Assignment.model_validate(g, from_attributes=True) for g in grants],
                   version=version, teams=teams, id=actor.id, username=actor.username, principal_type=actor.principal_type.value,
                   is_active=actor.is_active, roots=[] if restricted else [
                       RootInfo(id=root.id, path=root.path) for root in roots_for(db, actor)])


def info(db: Session, actor: Principal, token: str) -> SessionInfo:
    credential = db.get(PasswordCredential, actor.id)
    restricted = not credential or credential.must_change
    return SessionInfo(**profile(db, actor, restricted).model_dump(),
                       must_change=restricted, csrf_token=csrf(token))


def target(db: Session, identifier: str) -> Principal:
    principal = db.get(Principal, identifier, with_for_update=True)
    if not principal or principal.deleted_at or principal.principal_type != DbPrincipalType.ADMINISTRATIVE_USER:
        raise HTTPException(404, "Administrator unavailable")
    return principal


def register_identity(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def validation(request: Request, error: RequestValidationError) -> Response:
        if request.url.path.startswith(("/auth/", "/identity/", "/api/portal/", "/access-requests")):
            return JSONResponse({"detail": "Invalid identity request"}, status_code=422)
        return await request_validation_exception_handler(request, error)

    @app.exception_handler(BoundaryViolation)
    async def boundary_error(request: Request, error: BoundaryViolation) -> Response:
        return JSONResponse({"detail": "Outside selected root"}, status_code=403)

    @app.exception_handler(IntegrityError)
    async def conflict(request: Request, error: IntegrityError) -> Response:
        return JSONResponse({"detail": "Resource conflict"}, status_code=409)

    @app.post("/auth/login")
    def login(payload: Login, request: Request, response: Response, db: Session = request_session) -> SessionInfo:
        if request.headers.get("X-SFTP-Login") != "1":
            raise HTTPException(403, "Login header required")
        result = authenticate(db, payload.username, payload.password.get_secret_value(), payload.plane,
                              request.client.host if request.client else "local")
        if not result:
            raise HTTPException(401, "Invalid sign-in")
        actor, token = result
        response.set_cookie(COOKIE, token, secure=True, httponly=True, samesite="strict", path="/")
        response.headers["Cache-Control"] = "no-store"
        return info(db, actor, token)

    @app.get("/auth/session")
    def session_info(request: Request, response: Response, actor: Principal = Depends(authenticated),
                     db: Session = request_session) -> SessionInfo:
        response.headers["Cache-Control"] = "no-store"
        return info(db, actor, request.cookies[COOKIE])

    @app.post("/auth/logout", status_code=204)
    def logout(request: Request, response: Response, actor: Principal = Depends(authenticated),
               db: Session = request_session) -> None:
        db.delete(request.state.login)
        audit(db, actor, "logout", actor)
        db.commit()
        response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")

    @app.post("/auth/password", status_code=204)
    def change_password(payload: Change, response: Response, actor: Principal = Depends(authenticated),
                        db: Session = request_session) -> None:
        if not matches(db.get(PasswordCredential, actor.id), payload.current_password.get_secret_value()):
            invalidate(db, actor)
            audit(db, actor, "password_change", actor, "denied")
            db.commit()
            raise HTTPException(401, "Sign in again")
        try:
            set_password(db, actor, payload.password.get_secret_value(), temporary=False)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        audit(db, actor, "password_change", actor)
        db.commit()
        response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")

    @app.get("/identity/login-evidence")
    def login_evidence(actor: Principal = Depends(superuser), db: Session = request_session) -> dict[str, object]:
        # Hold both windows through the history read so rollover cannot hide or duplicate a count.
        current = [totals(row) for row in db.scalars(select(LoginDenials).order_by(LoginDenials.plane)
                   .with_for_update(read=True)) if row.invalid or row.restricted or row.capacity]
        previous = db.scalars(select(AuditEvent).where(AuditEvent.action == "login_denials")
                              .order_by(AuditEvent.timestamp.desc()).limit(192))
        return {"current": current,
                "completed": [event.details for event in previous]}

    @app.post("/identity/administrators/{identifier}/reset-restrictions", status_code=204)
    def unlock_admin(identifier: str, payload: ResetRestrictions, actor: Principal = Depends(superuser),
                     db: Session = request_session) -> None:
        unlock(db, actor, target(db, identifier), payload)

    @app.get("/identity/administrators")
    def administrators(actor: Principal = Depends(superuser), db: Session = request_session) -> list[Profile]:
        return [profile(db, p) for p in db.scalars(select(Principal).where(
            Principal.principal_type == DbPrincipalType.ADMINISTRATIVE_USER,
            Principal.deleted_at.is_(None)).order_by(Principal.username))]

    @app.post("/identity/administrators", status_code=201)
    def create_administrator(payload: CreateAdmin, actor: Principal = Depends(superuser),
                             db: Session = request_session) -> Profile:
        principal = PrincipalRepository(db).create(username=payload.username,
                                                  principal_type=DbPrincipalType.ADMINISTRATIVE_USER)
        principal.created_by_id = actor.id
        try:
            delegate(db, actor, principal, payload.root_ids, payload.grants(), creating=True)
            set_password(db, principal, payload.password.get_secret_value(), temporary=True)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        audit(db, actor, "administrator_created", principal)
        db.commit()
        return profile(db, principal)

    @app.put("/identity/administrators/{identifier}/roots")
    def assign_roots(identifier: str, payload: Roots, actor: Principal = Depends(superuser),
                     db: Session = request_session) -> Profile:
        principal = target(db, identifier)
        try:
            delegate(db, actor, principal, payload.root_ids, payload.grants(), payload.version)
        except StaleDelegation as exc:
            raise HTTPException(409, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        db.commit()
        return profile(db, principal)

    @app.post("/identity/administrators/{identifier}/reset", status_code=204)
    def reset_password(identifier: str, payload: NewPassword, actor: Principal = Depends(superuser),
                       db: Session = request_session) -> None:
        principal = target(db, identifier)
        try:
            set_password(db, principal, payload.password.get_secret_value(), temporary=True)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        audit(db, actor, "administrator_password_reset", principal)
        db.commit()
