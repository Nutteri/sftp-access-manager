"""Root-scoped, paginated reads for the end-user access overview."""
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload, selectinload

from sftp_access_manager.database.base import utc_now

from sftp_access_manager.database.models import (
    DbPrincipalType, EndUserRoot, Entitlement, Folder, InboundAuthorizedKey, Job, JobAction,
    PermissionGrant, Principal, Role, User,
)
from sftp_access_manager.database.models.ssh_key import PortalCredential

Subject = Literal["person", "target", "role", "folder", "grant"]
Filter = Literal["all", "active", "disabled", "unassigned"]


@dataclass(frozen=True)
class KeyInfo:
    entitlement_id: str
    fingerprint: str
    enabled: bool
    host: str
    port: int
    issued_at: datetime
    expires_at: datetime
    downloaded_at: datetime | None
    revoked_at: datetime | None
    installation: str
    removal: str | None
    current_format: bool | None
    origin: str = "generated"


@dataclass(frozen=True)
class Progress:
    id: str
    status: str
    applied: int
    total: int
    waiting: int


class OverviewRepository:
    def __init__(self, db: Session) -> None:
        self.db = db
        self.root: str = db.info["root_id"]

    def grant_folder(self, identifier: str) -> str | None:
        return self.db.scalar(select(PermissionGrant.folder_id).where(
            PermissionGrant.id == identifier, PermissionGrant.root_id == self.root))

    def focused_links(self, kind: Subject, identifier: str) -> list[str]:
        query = select(Entitlement.id).where(Entitlement.root_id == self.root, Entitlement.deleted_at.is_(None))
        if kind == "person":
            query = query.where(Entitlement.principal_id == identifier)
        elif kind == "target":
            query = query.where(Entitlement.target_id == identifier)
        else:
            query = query.join(Entitlement.target).join(User.roles)
            if kind == "role":
                query = query.where(Role.id == identifier)
            else:
                query = query.join(Role.permission_grants).join(PermissionGrant.folder).where(
                    PermissionGrant.root_id == self.root, Folder.root_id == self.root)
                if kind == "grant":
                    # Retain the former audience so alternate paths remain visible after revocation.
                    query = query.where(PermissionGrant.id == identifier)
                else:
                    query = query.where(Folder.id == identifier, Role.enabled, ~Role.retired,
                        Role.delete_job_id.is_(None), Folder.enabled, ~Folder.retired,
                        Folder.retirement_job_id.is_(None), PermissionGrant.enabled,
                        or_(PermissionGrant.expires_at.is_(None), PermissionGrant.expires_at > utc_now()))
        return list(self.db.scalars(query.distinct()))

    def people(self, search: str, state: Filter, offset: int, limit: int,
               focus: tuple[Subject, str] | None = None, matching: list[str] | None = None) -> tuple[list[tuple[Principal, str, str]], int]:
        query = select(Principal, EndUserRoot.enrollment_policy, EndUserRoot.provisioning_policy).join(EndUserRoot).where(
            EndUserRoot.root_id == self.root, Principal.principal_type == DbPrincipalType.END_USER,
            Principal.deleted_at.is_(None))
        links = select(Entitlement.principal_id).where(Entitlement.root_id == self.root,
                                                       Entitlement.deleted_at.is_(None))
        if focus:
            query = query.where(Principal.id == focus[1] if focus[0] == "person" else
                                Principal.id.in_(links.where(Entitlement.id.in_(matching or []))))
        if state == "unassigned":
            query = query.where(Principal.id.not_in(links))
        elif state != "all":
            query = query.where(Principal.is_active.is_(state == "active"))
        if search:
            targets = links.where(Entitlement.target_name.icontains(search, autoescape=True))
            paths = (links.join(Entitlement.target).join(User.roles)
                     .join(Role.permission_grants).join(PermissionGrant.folder)
                     .where(Role.enabled, ~Role.retired, Role.delete_job_id.is_(None),
                            Folder.enabled, ~Folder.retired, Folder.retirement_job_id.is_(None),
                            PermissionGrant.enabled,
                            or_(PermissionGrant.expires_at.is_(None), PermissionGrant.expires_at > utc_now()),
                            or_(Role.name.icontains(search, autoescape=True),
                                Folder.path.icontains(search, autoescape=True))))
            query = query.where(or_(Principal.username.icontains(search, autoescape=True),
                                    Principal.id.in_(targets), Principal.id.in_(paths)))
        total = self.db.scalar(select(func.count()).select_from(query.subquery())) or 0
        rows = self.db.execute(query.order_by(Principal.username, Principal.id).offset(offset).limit(limit))
        return [(person, policy, method) for person, policy, method in rows], total

    def entitlements(self, people: list[str]) -> list[Entitlement]:
        query = (select(Entitlement).where(Entitlement.root_id == self.root,
                 Entitlement.principal_id.in_(people), Entitlement.deleted_at.is_(None))
                 .options(joinedload(Entitlement.principal), joinedload(Entitlement.membership),
                          joinedload(Entitlement.provisioning_job).load_only(Job.id, Job.status, Job.root_id),
                          selectinload(Entitlement.target).selectinload(User.roles)
                          .selectinload(Role.permission_grants).joinedload(PermissionGrant.folder))
                 .order_by(Entitlement.target_name, Entitlement.id))
        return list(self.db.scalars(query))

    def assignment_counts(self, targets: set[str]) -> dict[str, int]:
        rows = self.db.execute(select(Entitlement.target_id, func.count()).where(
            Entitlement.root_id == self.root, Entitlement.target_id.in_(targets),
            Entitlement.deleted_at.is_(None)).group_by(Entitlement.target_id))
        return {target: count for target, count in rows if target}

    def keys(self, identifiers: list[str]) -> dict[str, list[KeyInfo]]:
        # Return only a format check for a pending pickup. Never fetch the envelope or key text.
        key, item = InboundAuthorizedKey, PortalCredential
        query = (select(key.entitlement_id, key.fingerprint, key.enabled, item.host, item.port, item.issued_at,
                        item.expires_at, item.downloaded_at, item.revoked_at, item.job_id, item.removal_job_id,
                        func.substr(item.sealed, 1, 6) == b"SFTP1:", item.origin)
                 .select_from(item).join(key, item.key_id == key.id).join(Entitlement, key.entitlement_id == Entitlement.id)
                 .where(item.root_id == self.root, Entitlement.root_id == self.root,
                        key.user_id == Entitlement.target_id, key.entitlement_id.in_(identifiers))
                 .order_by(item.issued_at.desc(), item.key_id))
        result: dict[str, list[KeyInfo]] = defaultdict(list)
        for row in self.db.execute(query):
            data = KeyInfo(*row)
            if not result[data.entitlement_id] or data.removal:
                result[data.entitlement_id].append(data)
        return result

    def progress(self, identifiers: set[str]) -> dict[str, Progress]:
        rows = self.db.execute(select(Job.id, Job.status, JobAction.apply_status, JobAction.approval_required,
                                     JobAction.approved, JobAction.applied_at)
                               .outerjoin(JobAction, Job.id == JobAction.job_id)
                               .where(Job.root_id == self.root, Job.id.in_(identifiers)))
        result: dict[str, Progress] = {}
        for identifier, status, action, required, approved, applied_at in rows:
            previous = result.get(identifier, Progress(identifier, status, 0, 0, 0))
            result[identifier] = Progress(
                identifier, status, previous.applied + int(action == "applied" and bool(approved and applied_at)),
                previous.total + int(action is not None),
                previous.waiting + int(bool(required and not approved and action in {"pending", "withdrawn"})))
        return result
