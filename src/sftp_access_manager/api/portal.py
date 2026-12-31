"""Portal endpoints use the authenticated human's membership, never a caller-selected root."""
from datetime import UTC, datetime, timedelta
import hmac

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.api.dependencies import authenticated, request_session
from sftp_access_manager.api.identity import Input
from sftp_access_manager.config.settings import Settings
from sftp_access_manager.core.access_overview import access_paths, access_state, account_status
from sftp_access_manager.database.models import (
    AuditEvent, DbPrincipalType, EndUserRoot, Entitlement, JobAction, ManagedSftpRoot, PasswordCredential, Principal, User,
)
from sftp_access_manager.database.models.ssh_key import PortalCredential
from sftp_access_manager.identity import credentials
from sftp_access_manager.identity.auth import audit, invalidate, matches, now
from sftp_access_manager.identity.boundary import bind_root
from sftp_access_manager.identity.key_material import KeyStorageError


class KeyRequest(Input):
    password: SecretStr = Field(min_length=1, max_length=256)
    previous: str | None = Field(default=None, min_length=1, max_length=64)


class PublicKeyInput(Input):
    public_key: SecretStr = Field(min_length=1, max_length=4096)


class ImportRequest(KeyRequest, PublicKeyInput):
    challenge: SecretStr = Field(default=SecretStr(""), max_length=128)
    signature: SecretStr = Field(default=SecretStr(""), max_length=4096)


class KeyPreview(BaseModel):
    algorithm: str
    fingerprint: str
    challenge: str


class Pickup(Input):
    password: SecretStr | None = Field(default=None, min_length=1, max_length=256)
    confirmation: SecretStr | None = Field(default=None, min_length=64, max_length=64)


def pickup_confirmation(request: Request, key_id: str) -> str:
    """Return only on issue. The session digest stays server-side."""
    return hmac.digest(request.state.login.digest.encode(), b"portal-pickup-v1:" + key_id.encode(), "sha256").hex()


class Revoke(Input):
    confirm: str = Field(min_length=1, max_length=32)


class PortalFolder(BaseModel):
    path: str
    permission: str
    changes_at: datetime | None


class Account(BaseModel):
    access: str
    folders: list[PortalFolder]
    awaiting_approval: bool
    provisioning_policy: str
    origin: str | None
    enrollment_policy: str
    id: str
    username: str
    expires_at: datetime | None
    status: str
    key_id: str | None
    fingerprint: str | None
    key_expires_at: datetime | None
    issued_at: datetime | None
    downloaded_at: datetime | None
    removal_status: str | None


class Issued(Account):
    confirmation: str


class Event(BaseModel):
    timestamp: datetime
    event: str
    account: str
    fingerprint: str


class Overview(BaseModel):
    username: str
    display_name: str | None
    email: str | None
    host: str | None
    host_fingerprints: tuple[str, ...]
    port: int
    key_days: int
    targets: list[Account]
    activity: list[Event]


def portal_actor(request: Request, response: Response, actor: Principal = Depends(authenticated),
                 db: Session = request_session) -> Principal:
    if (actor.principal_type != DbPrincipalType.END_USER or request.state.login.plane != "portal"
            or request.state.must_change or "X-SFTP-Root" in request.headers):
        raise HTTPException(403, "End-user session required")
    membership = db.get(EndUserRoot, actor.id)
    root = db.get(ManagedSftpRoot, membership.root_id) if membership else None
    if not root:
        raise HTTPException(403, "No assigned root")
    bind_root(db, root)
    response.headers["Cache-Control"] = "no-store"
    return actor


def owned(db: Session, actor: Principal, identifier: str) -> Entitlement:
    grant = db.scalar(select(Entitlement).where(
        Entitlement.id == identifier, Entitlement.principal_id == actor.id,
        Entitlement.root_id == db.info["root_id"], Entitlement.disabled_at.is_(None),
        Entitlement.deleted_at.is_(None)).with_for_update())
    if not grant or not grant.target_id or not db.get(User, grant.target_id, with_for_update=True):
        raise HTTPException(404, "Target unavailable")
    return grant


def current(db: Session, grant: Entitlement, key_id: str) -> PortalCredential:
    item = credentials.latest(db, grant)
    if not item or item.key_id != key_id:
        raise HTTPException(404, "Credential unavailable")
    return item


def utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value else None


def account(db: Session, grant: Entitlement, settings: Settings) -> Account:
    item = credentials.latest(db, grant)
    access = access_state(grant, account_status(grant.target))
    status = credentials.state(db, grant, item, settings)
    awaiting = bool(status == "pending" and item and db.scalar(select(JobAction.id).where(
        JobAction.job_id == item.job_id, JobAction.approval_required.is_(True),
        JobAction.approved.is_(False)).limit(1)))
    deadline = utc(grant.expires_at)
    if grant.target and grant.target.expires_on:
        cutoff = datetime.combine(grant.target.expires_on, datetime.min.time(), tzinfo=UTC)
        deadline = min(deadline or cutoff, cutoff)
    folders = []
    if access == "active":
        for folder in access_paths(grant.target, db.info["root_path"], True):
            strongest = [source.expires_at for source in folder.sources if source.permission == folder.permission]
            change = None if None in strongest else max(value for value in strongest if value is not None)
            folders.append(PortalFolder(path=folder.path, permission=folder.permission,
                                        changes_at=change if change and (not deadline or change < deadline) else None))
    return Account(access=access, folders=folders, awaiting_approval=awaiting,
                   provisioning_policy=grant.membership.provisioning_policy if grant.membership else "unavailable",
                   origin=item.origin if item else None,
                   enrollment_policy=grant.membership.enrollment_policy if grant.membership else "manual",
                   id=grant.id, username=grant.target_name, expires_at=deadline, status=status,
                   key_id=item.key_id if item and not item.revoked_at else None,
                   fingerprint=item.key.fingerprint if item else None,
                   key_expires_at=utc(item.expires_at) if item else None,
                   issued_at=utc(item.issued_at) if item else None,
                   downloaded_at=utc(item.downloaded_at) if item else None,
                   removal_status=credentials.last_removal(db, grant) if item else None)


def reauthenticate(db: Session, actor: Principal, password: str) -> None:
    if not matches(db.get(PasswordCredential, actor.id), password):
        invalidate(db, actor)
        audit(db, actor, "portal_reauthentication", actor, "denied")
        db.commit()
        raise HTTPException(401, "Sign in again")


def register_portal(app: FastAPI) -> None:
    @app.exception_handler(KeyStorageError)
    async def unavailable(request: Request, error: KeyStorageError) -> JSONResponse:
        return JSONResponse({"detail": "Key service unavailable. Contact your administrator."}, status_code=503)

    @app.get("/api/portal/me")
    def portal_overview(actor: Principal = Depends(portal_actor), db: Session = request_session) -> Overview:
        settings = app.state.settings
        grants = db.scalars(select(Entitlement).where(
            Entitlement.principal_id == actor.id, Entitlement.root_id == db.info["root_id"],
            Entitlement.disabled_at.is_(None), Entitlement.deleted_at.is_(None),
            Entitlement.target_id.is_not(None)).order_by(Entitlement.target_name))
        events = db.scalars(select(AuditEvent).where(
            AuditEvent.target_type == "portal_key", AuditEvent.target_id == actor.id
        ).order_by(AuditEvent.timestamp.desc()).limit(30))
        return Overview(username=actor.username, display_name=actor.display_name, email=actor.email,
                        host=settings.portal_host, host_fingerprints=settings.host_fingerprints, port=settings.portal_port, key_days=settings.portal_key_days,
                        targets=[account(db, grant, settings) for grant in grants],
                        activity=[Event(timestamp=e.timestamp.replace(tzinfo=UTC), event=e.action,
                                        account=str(e.details["account"]), fingerprint=str(e.details["fingerprint"]))
                                  for e in events])

    @app.post("/api/portal/targets/{identifier}/keys/validate")
    def validate_key(request: Request, identifier: str, payload: PublicKeyInput, actor: Principal = Depends(portal_actor),
                     db: Session = request_session) -> KeyPreview:
        from sftp_access_manager.identity.key_proof import challenge
        key, context = credentials.validate_import(db, owned(db, actor, identifier), payload.public_key.get_secret_value())
        return KeyPreview(algorithm=key.algorithm, fingerprint=key.fingerprint,
                          challenge=challenge(request.state.login.digest, context))

    @app.post("/api/portal/targets/{identifier}/keys/import", status_code=201)
    def import_key(request: Request, identifier: str, payload: ImportRequest, actor: Principal = Depends(portal_actor),
                   db: Session = request_session) -> Account:
        grant = owned(db, actor, identifier)
        reauthenticate(db, actor, payload.password.get_secret_value())
        credentials.issue(db, grant, app.state.settings, payload.previous,
                          public_key=payload.public_key.get_secret_value(), session_digest=request.state.login.digest,
                          challenge=payload.challenge.get_secret_value(), signature=payload.signature.get_secret_value())
        result = account(db, grant, app.state.settings)
        db.commit()
        return result

    @app.post("/api/portal/targets/{identifier}/keys", status_code=201)
    def request_key(request: Request, identifier: str, payload: KeyRequest, actor: Principal = Depends(portal_actor),
                    db: Session = request_session) -> Issued:
        grant = owned(db, actor, identifier)
        reauthenticate(db, actor, payload.password.get_secret_value())
        item = credentials.issue(db, grant, app.state.settings, payload.previous)
        result = Issued(**account(db, grant, app.state.settings).model_dump(),
                        confirmation=pickup_confirmation(request, item.key_id))
        db.commit()
        return result

    @app.post("/api/portal/targets/{identifier}/keys/{key_id}/download")
    def download_key(request: Request, identifier: str, key_id: str, payload: Pickup,
                     actor: Principal = Depends(portal_actor), db: Session = request_session) -> Response:
        grant = owned(db, actor, identifier)
        item = current(db, grant, key_id)
        if payload.password is not None and payload.confirmation is None:
            reauthenticate(db, actor, payload.password.get_secret_value())
        elif payload.confirmation is not None and payload.password is None:
            proof = payload.confirmation.get_secret_value().encode()
            if (not timedelta(0) <= now() - item.issued_at < timedelta(minutes=5)
                    or not hmac.compare_digest(proof, pickup_confirmation(request, key_id).encode())):
                raise HTTPException(409, "Confirm your portal password again")
        else:
            raise HTTPException(422, "Provide one pickup confirmation")
        protected = credentials.collect(db, grant, item, app.state.settings)
        return Response(content=protected, media_type="application/octet-stream", headers={
            "Content-Disposition": 'attachment; filename="sftp-identity.key"',
            "Cache-Control": "no-store, private", "Pragma": "no-cache", "X-Content-Type-Options": "nosniff"})

    @app.post("/api/portal/targets/{identifier}/keys/{key_id}/revoke")
    def revoke_key(identifier: str, key_id: str, payload: Revoke, actor: Principal = Depends(portal_actor),
                   db: Session = request_session) -> Account:
        grant = owned(db, actor, identifier)
        if payload.confirm != grant.target_name:
            raise HTTPException(409, "Confirm the exact target account")
        credentials.retire(db, grant, current(db, grant, key_id), "revoked")
        result = account(db, grant, app.state.settings)
        db.commit()
        return result
