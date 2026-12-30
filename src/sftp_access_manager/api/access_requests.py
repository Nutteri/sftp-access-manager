"""Administrator-only, root-bound draft endpoints."""
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from sftp_access_manager.api.dependencies import get_current_principal, request_session
from sftp_access_manager.api.rbac_route_inventory import REQUEST_PERMISSIONS
from sftp_access_manager.core.application_services import ReadOnlyManagementError
from sftp_access_manager.core.job_lifecycle import lock_review
from sftp_access_manager.core.request_approval import Decision, record_decision, review_request
from sftp_access_manager.core.provisioning import submit
from sftp_access_manager.core.access_requests import Requests, RequestUnavailable
from sftp_access_manager.core.onboarding import Defaults, Input, Intent
from sftp_access_manager.database.models import Job, JobAction, Principal
from sftp_access_manager.database.repositories import JobRepository
from sftp_access_manager.errors.validation import ValidationError
from sftp_access_manager.rbac.permissions import ROOT_CONFIGURE, GRANT_DISABLE, JOB_APPROVE, JOB_READ, RECONCILE_PLAN_READ


class Create(Input):
    client_ref: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9._-]{1,100}$")
    intent: Intent = Field(default_factory=Intent)


class Version(Input):
    version: int = Field(ge=1, strict=True)


class Submission(Version):
    digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    password: SecretStr | None = Field(default=None, min_length=15, max_length=256)


class RequestDecision(Input):
    decision: Decision
    digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    action_count: int = Field(strict=True, ge=1, le=501)
    reason: str = Field(min_length=1, max_length=1024)


class Edit(Version):
    intent: Intent


class SettingsChange(Input):
    version: int = Field(ge=0, strict=True)
    defaults: Defaults


class Draft(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    version: int
    provisioning_job_id: str | None
    requester_id: str
    root_id: str
    client_ref: str | None
    status: str
    intent: Intent


def authorized(actor: Principal = Depends(get_current_principal), db: Session = request_session) -> Requests:
    from sftp_access_manager.api.app import require_permission_scope
    for permission in REQUEST_PERMISSIONS:
        require_permission_scope(db, actor, permission, db.info["root_path"])
    return Requests(db, actor)


Service = Annotated[Requests, Depends(authorized)]


def register_requests(app: FastAPI) -> None:
    from sftp_access_manager.api.app import require_permission_scope

    def locked_job(job_id: str, db: Session, actor: Principal) -> tuple[Job, list[JobAction]]:
        from sftp_access_manager.api.app import require_job_action_approval, require_job_read
        job = JobRepository(db).get(job_id)
        if not job or job.root_id != db.info["root_id"]:
            raise HTTPException(404, "Job unavailable")
        actions = lock_review(db, job)
        require_job_read(db, actor, job)
        for action in actions:
            require_job_action_approval(db, actor, action)
        return job, actions

    @app.get("/jobs/{job_id}/request-approval")
    def request_review(job_id: str, actor: Principal = Depends(get_current_principal),
                       db: Session = request_session) -> dict[str, object]:
        for permission in (JOB_READ, JOB_APPROVE):
            require_permission_scope(db, actor, permission, db.info["root_path"])
        job, actions = locked_job(job_id, db, actor)
        try:
            return review_request(db, job, actions)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/jobs/{job_id}/request-approval")
    def request_decision(job_id: str, payload: RequestDecision, actor: Principal = Depends(get_current_principal),
                         db: Session = request_session) -> dict[str, object]:
        for permission in (JOB_READ, JOB_APPROVE):
            require_permission_scope(db, actor, permission, db.info["root_path"])
        job, actions = locked_job(job_id, db, actor)
        try:
            result = record_decision(db, job, actions, actor, payload.decision, payload.reason,
                                     payload.digest, payload.action_count)
            db.commit()
            return result
        except ValueError as exc:
            db.rollback()
            raise HTTPException(409, str(exc)) from exc

    @app.get("/access-requests")
    def list_requests(service: Service, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100)) -> list[Draft]:
        return [Draft.model_validate(row) for row in service.repo.list_requests(offset, limit)]

    @app.get("/access-requests/options")
    def options(service: Service) -> dict[str, object]:
        return service.options()

    @app.put("/access-requests/defaults")
    def set_defaults(payload: SettingsChange, service: Service) -> dict[str, int]:
        require_permission_scope(service.db, service.actor, ROOT_CONFIGURE, service.db.info["root_path"])
        try:
            revision = service.configure(payload.version, payload.defaults)
            service.db.commit()
        except ValueError as exc:
            service.db.rollback()
            raise HTTPException(409, str(exc)) from exc
        except IntegrityError as exc:
            service.db.rollback()
            raise HTTPException(409, "Defaults changed. Refresh first") from exc
        return {"version": revision}

    @app.post("/access-requests", status_code=201)
    def create_request(payload: Create, service: Service) -> Draft:
        try:
            item = Draft.model_validate(service.create(payload.intent, payload.client_ref))
            service.db.commit()
        except IntegrityError as exc:
            service.db.rollback()
            raise HTTPException(409, "Request reference unavailable") from exc
        return item

    @app.get("/access-requests/{identifier}")
    def get_request(identifier: str, service: Service) -> Draft:
        try:
            return Draft.model_validate(service.read(identifier))
        except RequestUnavailable as exc:
            raise HTTPException(404, "Request unavailable") from exc

    def update(identifier: str, service: Requests, version: int, intent: Intent | None) -> Draft:
        try:
            result = Draft.model_validate(service.change(identifier, version, intent))
            service.db.commit()
            return result
        except RequestUnavailable as exc:
            raise HTTPException(404, "Request unavailable") from exc
        except ValueError as exc:
            raise HTTPException(409, "Draft closed or changed. Refresh first") from exc

    @app.put("/access-requests/{identifier}")
    def edit_request(identifier: str, payload: Edit, service: Service) -> Draft:
        return update(identifier, service, payload.version, payload.intent)

    @app.post("/access-requests/{identifier}/cancel")
    def cancel_request(identifier: str, payload: Version, service: Service) -> Draft:
        return update(identifier, service, payload.version, None)

    @app.post("/access-requests/{identifier}/submit", status_code=202)
    def submit_request(identifier: str, payload: Submission, service: Service) -> Draft:
        from sftp_access_manager.api.app import read_only_management_service
        db = service.db
        require_permission_scope(db, service.actor, RECONCILE_PLAN_READ, db.info["root_path"])
        try:
            item = service.read(identifier)
            if any(g.expires_at for g in Intent.model_validate(item.intent).access):
                require_permission_scope(db, service.actor, GRANT_DISABLE, db.info["root_path"])
            db.info["audit_request_id"] = item.id
            result = Draft.model_validate(submit(
                service, read_only_management_service(app, db), identifier, payload.version, payload.digest,
                payload.password.get_secret_value() if payload.password else None,
            ))
            db.commit()
            return result
        except RequestUnavailable as exc:
            db.rollback()
            raise HTTPException(404, "Request unavailable") from exc
        except ReadOnlyManagementError as exc:
            db.rollback()
            raise HTTPException(503, "Unable to verify host inventory. Check the managed root.") from exc
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(409, "Resource changed or already reserved. Review again.") from exc
        except (ValueError, ValidationError) as exc:
            db.rollback()
            raise HTTPException(409, str(exc)) from exc

        finally:
            db.info.pop("audit_request_id", None)

    @app.post("/access-requests/{identifier}/preview")
    def preview_request(identifier: str, payload: Version, service: Service) -> dict[str, object]:
        try:
            result = service.preview(identifier, payload.version)
            service.db.commit()
            return result
        except RequestUnavailable as exc:
            raise HTTPException(404, "Request unavailable") from exc
        except (ValueError, ValidationError) as exc:
            raise HTTPException(409, str(exc)) from exc
