"""Private drafts and per-root policy. Name checks return no foreign resource data."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import AccessRequest, OnboardingDefaults, Role, User


class RequestRepository:
    def __init__(self, db: Session, requester_id: str) -> None:
        self.db = db
        self.root_id: str = db.info["root_id"]
        self.requester_id = requester_id

    def get(self, identifier: str, *, lock: bool = False) -> AccessRequest | None:
        query = select(AccessRequest).where(
            AccessRequest.root_id == self.root_id, AccessRequest.requester_id == self.requester_id,
            AccessRequest.id == identifier)
        return self.db.scalar(query.with_for_update().execution_options(populate_existing=True) if lock else query)

    def list_requests(self, offset: int, limit: int) -> list[AccessRequest]:
        return list(self.db.scalars(select(AccessRequest).where(
            AccessRequest.root_id == self.root_id, AccessRequest.requester_id == self.requester_id
        ).order_by(AccessRequest.created_at.desc(), AccessRequest.id).offset(offset).limit(limit)))

    def defaults(self, *, lock: bool = False) -> OnboardingDefaults | None:
        query = select(OnboardingDefaults).where(OnboardingDefaults.root_id == self.root_id)
        return self.db.scalar(query.with_for_update().execution_options(populate_existing=True) if lock else query)

    def occupied(self) -> tuple[set[str], set[str]]:
        # Unique Linux names span all roots, including tombstones. Never return this projection to clients.
        roles = Role.__table__.c
        targets = set(self.db.scalars(select(User.__table__.c.username)))
        names = set(self.db.scalars(select(roles.name)))
        names.update(group.removeprefix("sftp_") for group in self.db.scalars(select(roles.linux_group)))
        return targets, names
