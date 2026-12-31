"""Management-plane endpoints for scoped human identities and their target access."""
from typing import Literal
from sftp_access_manager.identity.public_keys import Provisioning
from datetime import UTC, datetime

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.api.dependencies import get_current_principal, request_session, superuser
from sftp_access_manager.api.identity import Input, NewPassword, target, ResetRestrictions, unlock
from sftp_access_manager.database.models import EndUserRoot, Entitlement, Principal, PasswordCredential
from sftp_access_manager.identity.protection import restrictions
from sftp_access_manager.identity import enrollment, entitlements, lifecycle
from sftp_access_manager.identity.auth import audit, now, set_password
from sftp_access_manager.identity.lifecycle import Transition
from sftp_access_manager.rbac.permissions import (
    ENTITLEMENT_MANAGE, ENTITLEMENT_READ, HUMAN_CREATE, HUMAN_LIFECYCLE, HUMAN_READ,
    HUMAN_RESET_PASSWORD, HUMAN_UPDATE,
)


class Confirm(Input):
    confirm: str = Field(min_length=1, max_length=255)


class PersonCreate(NewPassword):
    provisioning_policy: Provisioning = "generate"
    enrollment_policy: Literal["automatic", "manual"] = "automatic"
    username: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,254}$")


class GrantCreate(Input):
    target_id: str = Field(min_length=1, max_length=64)
    expires_at: AwareDatetime | None = None


class GrantInfo(BaseModel):
    id: str
    target_id: str | None
    target_name: str
    disabled: bool
    effective: bool
    expired: bool
    expires_at: datetime | None
    removal_job_id: str | None


class ProfileUpdate(Input):
    display_name: str | None = Field(max_length=255, min_length=1, pattern=r"^[^\x00-\x1f\x7f]+$")


class EnrollmentChange(Input):
    provisioning_policy: Provisioning | None = None
    enrollment_policy: Literal["automatic", "manual"]
    policy_revision: int = Field(strict=True, ge=1)
    reason: str = Field(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f\x7f]+$")


class PersonInfo(BaseModel):
    restrictions: dict[str, str] = {}
    last_login: str | None = None
    provisioning_policy: Provisioning
    policy_revision: int
    display_name: str | None
    enrollment_policy: str
    id: str
    username: str
    is_active: bool
    entitlements: list[GrantInfo]


class Outcome(BaseModel):
    removal_jobs: list[str]


def grant_info(grant: Entitlement) -> GrantInfo:
    expiry = grant.expires_at
    return GrantInfo(id=grant.id, target_id=grant.target_id, target_name=grant.target_name,
                     disabled=bool(grant.disabled_at), effective=grant.effective,
                     expired=bool(expiry and expiry <= now()),
                     expires_at=expiry.replace(tzinfo=UTC) if expiry else None,
                     removal_job_id=grant.removal_job_id)


def person_info(db: Session, person: Principal) -> PersonInfo:
    grants = db.scalars(select(Entitlement).where(
        Entitlement.principal_id == person.id, Entitlement.deleted_at.is_(None)
    ).order_by(Entitlement.target_name))
    membership = db.get(EndUserRoot, person.id)
    if not membership or membership.root_id != db.info["root_id"]:
        raise HTTPException(404, "End user unavailable")
    return PersonInfo(restrictions=restrictions(db.get(PasswordCredential, person.id), now()),
                      last_login=person.last_login_at.isoformat() + "Z" if person.last_login_at else None,
                      provisioning_policy=membership.provisioning_policy, policy_revision=membership.policy_revision, display_name=person.display_name, enrollment_policy=membership.enrollment_policy, id=person.id, username=person.username, is_active=person.is_active,
                      entitlements=[grant_info(g) for g in grants])


def find_person(db: Session, identifier: str) -> Principal:
    matches = lifecycle.end_users(db, identifier)
    if not matches:
        raise HTTPException(404, "End user unavailable")
    return matches[0]


def register_people(app: FastAPI) -> None:
    from sftp_access_manager.api.app import require_permission_scope

    @app.exception_handler(entitlements.AccessConflict)
    async def conflict(request: Request, error: entitlements.AccessConflict) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, status_code=409)

    @app.post("/identity/administrators/{identifier}/lifecycle/{action}")
    def manage_admin(identifier: str, action: Transition, payload: Confirm, actor: Principal = Depends(superuser),
                     db: Session = request_session) -> Outcome:
        jobs = lifecycle.transition(db, actor, target(db, identifier), action, payload.confirm)
        db.commit()
        return Outcome(removal_jobs=jobs)

    @app.get("/identity/end-users")
    def list_people(actor: Principal = Depends(get_current_principal), db: Session = request_session) -> list[PersonInfo]:
        require_permission_scope(db, actor, HUMAN_READ, db.info["root_path"])
        require_permission_scope(db, actor, ENTITLEMENT_READ, db.info["root_path"])
        return [person_info(db, person) for person in lifecycle.end_users(db)]

    @app.post("/identity/end-users", status_code=201)
    def create_person(payload: PersonCreate, actor: Principal = Depends(get_current_principal),
                      db: Session = request_session) -> PersonInfo:
        require_permission_scope(db, actor, HUMAN_CREATE, db.info["root_path"])
        try:
            person = lifecycle.create_end_user(db, actor, payload.username, payload.password.get_secret_value(),
                                               payload.enrollment_policy, payload.provisioning_policy)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        db.commit()
        return person_info(db, person)

    @app.post("/identity/end-users/{identifier}/lifecycle/{action}")
    def manage_person(identifier: str, action: Transition, payload: Confirm,
                      actor: Principal = Depends(get_current_principal), db: Session = request_session) -> Outcome:
        require_permission_scope(db, actor, HUMAN_LIFECYCLE, db.info["root_path"])
        require_permission_scope(db, actor, ENTITLEMENT_MANAGE, db.info["root_path"])
        jobs = lifecycle.transition(db, actor, find_person(db, identifier), action, payload.confirm)
        db.commit()
        return Outcome(removal_jobs=jobs)

    @app.post("/identity/end-users/{identifier}/enrollment-policy")
    def update_enrollment(identifier: str, payload: EnrollmentChange, actor: Principal = Depends(get_current_principal),
                          db: Session = request_session) -> dict[str, list[str]]:
        require_permission_scope(db, actor, HUMAN_UPDATE, db.info["root_path"])
        if not payload.reason.strip():
            raise HTTPException(422, "A reason is required")
        jobs = enrollment.change_policy(db, actor, find_person(db, identifier), payload.enrollment_policy,
                                        payload.policy_revision, payload.reason.strip(), payload.provisioning_policy)
        db.commit()
        return {"pending_jobs": jobs}

    @app.patch("/identity/end-users/{identifier}", status_code=204)
    def update_person(identifier: str, payload: ProfileUpdate, actor: Principal = Depends(get_current_principal),
                      db: Session = request_session) -> None:
        require_permission_scope(db, actor, HUMAN_UPDATE, db.info["root_path"])
        person = find_person(db, identifier)
        value = payload.display_name.strip() if payload.display_name is not None else None
        if value == "":
            raise HTTPException(422, "Blank display name")
        person.display_name = value
        audit(db, actor, "end_user_profile_updated", person, fields=["display_name"])
        db.commit()

    @app.post("/identity/end-users/{identifier}/reset-restrictions", status_code=204)
    def unlock_person(identifier: str, payload: ResetRestrictions, actor: Principal = Depends(get_current_principal),
                      db: Session = request_session) -> None:
        require_permission_scope(db, actor, HUMAN_RESET_PASSWORD, db.info["root_path"])
        unlock(db, actor, find_person(db, identifier), payload)

    @app.post("/identity/end-users/{identifier}/reset", status_code=204)
    def reset_person(identifier: str, payload: NewPassword, actor: Principal = Depends(get_current_principal),
                     db: Session = request_session) -> None:
        require_permission_scope(db, actor, HUMAN_RESET_PASSWORD, db.info["root_path"])
        person = find_person(db, identifier)
        try:
            set_password(db, person, payload.password.get_secret_value(), temporary=True)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        audit(db, actor, "end_user_password_reset", person)
        db.commit()

    @app.post("/identity/end-users/{identifier}/entitlements", status_code=201)
    def create_entitlement(identifier: str, payload: GrantCreate, actor: Principal = Depends(get_current_principal),
                           db: Session = request_session) -> GrantInfo:
        require_permission_scope(db, actor, ENTITLEMENT_MANAGE, db.info["root_path"])
        expiry = payload.expires_at.astimezone(UTC).replace(tzinfo=None) if payload.expires_at else None
        grant = entitlements.create(db, actor, find_person(db, identifier), payload.target_id, expiry)
        db.commit()
        return grant_info(grant)

    @app.post("/identity/end-users/{identifier}/entitlements/{grant_id}/{action}")
    def manage_entitlement(identifier: str, grant_id: str, action: Transition, payload: Confirm,
                           actor: Principal = Depends(get_current_principal), db: Session = request_session) -> Outcome:
        require_permission_scope(db, actor, ENTITLEMENT_MANAGE, db.info["root_path"])
        person = find_person(db, identifier)
        grant = db.scalar(select(Entitlement).where(
            Entitlement.id == grant_id, Entitlement.principal_id == person.id,
            Entitlement.deleted_at.is_(None)).with_for_update())
        if not grant:
            raise HTTPException(404, "Entitlement unavailable")
        entitlements.change(db, actor, grant, action, payload.confirm)
        jobs = [grant.removal_job_id] if action == "disable" and grant.removal_job_id else []
        db.commit()
        return Outcome(removal_jobs=jobs)
