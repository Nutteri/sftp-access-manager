"""Onboarding draft lifecycle. One intent per call, no browser or import transport dependency."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.access_preview import preview, usable
from sftp_access_manager.core.onboarding import Defaults, FOLDER_IDENTITY, FOLDER_MODE, Intent
from sftp_access_manager.database.models import (
    AccessRequest, AuditEvent, Folder, OnboardingDefaults, Principal, Role, User,
)
from sftp_access_manager.database.repositories.access_requests import RequestRepository
from sftp_access_manager.identity.lifecycle import end_users


class RequestUnavailable(Exception):
    pass


class Requests:
    def __init__(self, db: Session, actor: Principal) -> None:
        self.db = db
        self.actor = actor
        self.repo = RequestRepository(db, actor.id)

    def record(self, action: str, identifier: str, version: int, **details: object) -> None:
        self.db.add(AuditEvent(actor=self.actor.username, action="access_request_" + action,
                               target_type="access_request", target_id=identifier, result="success",
                               details={"version": version, "actor_id": self.actor.id, **details}))

    def policy(self) -> tuple[Defaults, int]:
        current = self.repo.defaults()
        # Legacy per-root ownership settings cannot override worker policy.
        settings = Defaults.model_validate(current.settings) if current else Defaults()
        return Defaults(parent=settings.parent, enrollment_policy=settings.enrollment_policy,
                        owner=FOLDER_IDENTITY, group=FOLDER_IDENTITY, mode=format(FOLDER_MODE, "04o")), (
                            current.version if current else 0)

    def options(self) -> dict[str, object]:
        from sftp_access_manager.identity.dedicated import unavailable
        settings, version = self.policy()
        root = self.db.info["root_path"]
        return {
            "defaults": settings.model_dump(), "version": version, "root": root,
            "people": [{"id": p.id, "username": p.username} for p in end_users(self.db) if p.is_active],
            "targets": [{"id": t.id, "username": t.username} for t in self.db.scalars(
                select(User).order_by(User.username)) if t.access_enabled and not unavailable(self.db, t)],
            "roles": [{"id": r.id, "name": r.name} for r in self.db.scalars(
                select(Role).order_by(Role.name)) if usable(r)],
            "folders": [{"id": f.id, "path": f.path.removeprefix(root)} for f in self.db.scalars(
                select(Folder).where(Folder.enabled, ~Folder.retired, Folder.retirement_job_id.is_(None))
                .order_by(Folder.path))],
        }

    def configure(self, version: int, defaults: Defaults) -> int:
        if defaults.parent == "/":
            raise ValueError("Choose a prepared subdirectory instead of the jail root")
        current = self.repo.defaults(lock=True)
        if (current.version if current else 0) != version:
            raise ValueError("Defaults changed. Refresh first")
        previous = current.settings if current else None
        if not current:
            current = OnboardingDefaults(root_id=self.repo.root_id)
            self.db.add(current)
        current.version = version + 1
        current.settings = defaults.model_dump()
        self.record("defaults_updated", self.repo.root_id, current.version, settings=current.settings,
                    before=previous, after=current.settings)
        return current.version

    def read(self, identifier: str, version: int | None = None) -> AccessRequest:
        request = self.repo.get(identifier, lock=version is not None)
        if not request:
            raise RequestUnavailable()
        if version is not None and (request.version != version or request.status != "draft"):
            raise ValueError("Draft closed or changed. Refresh first")
        return request

    def create(self, intent: Intent, client_ref: str | None) -> AccessRequest:
        item = AccessRequest(root_id=self.repo.root_id, requester_id=self.actor.id, client_ref=client_ref,
                             intent=intent.model_dump(mode="json"))
        self.db.add(item)
        self.db.flush()
        self.record("created", item.id, item.version)
        return item

    def change(self, identifier: str, version: int, intent: Intent | None = None) -> AccessRequest:
        item = self.read(identifier, version)
        if intent is None:
            item.status = "cancelled"
        else:
            item.intent = intent.model_dump(mode="json")
        item.version += 1
        self.record("cancelled" if intent is None else "edited", item.id, item.version)
        return item

    def preview(self, identifier: str, version: int) -> dict[str, object]:
        item = self.read(identifier, version)
        settings, revision = self.policy()
        result = preview(self.db, self.repo, Intent.model_validate(item.intent), settings, revision, version)
        self.record("previewed", item.id, version, digest=result["digest"], defaults_version=revision)
        return result
