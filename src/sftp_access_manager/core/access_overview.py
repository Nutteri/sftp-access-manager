"""Read-only end-user access, credential and provisioning projections."""
from collections import defaultdict
from datetime import UTC, date, datetime

from pydantic import BaseModel
from sqlalchemy.orm import Session

from sftp_access_manager.config.settings import Settings
from sftp_access_manager.core.effective_access import canonical_permission, highest_permission
from sftp_access_manager.database.models import Entitlement, User
from sftp_access_manager.database.repositories.access_overview import Filter, KeyInfo, OverviewRepository, Progress, Subject
from sftp_access_manager.identity.auth import now


class Source(BaseModel):
    grant_id: str
    role_id: str
    role: str
    permission: str
    expires_at: datetime | None


class FolderAccess(BaseModel):
    id: str
    path: str
    permission: str
    effective: bool
    sources: list[Source]


class Credential(BaseModel):
    origin: str | None = None
    status: str
    fingerprint: str | None = None
    expires_at: datetime | None = None
    downloaded_at: datetime | None = None
    issued_at: datetime | None = None
    installation: Progress | None = None


class Account(BaseModel):
    target_id: str | None
    username: str
    target_status: str
    target_expires_on: date | None
    access: str
    expires_at: datetime | None
    other_assignments: int
    folders: list[FolderAccess]
    provisioning: Progress | None
    credential: Credential
    removals: list[Progress]


class Person(BaseModel):
    id: str
    username: str
    active: bool
    enrollment_policy: str
    provisioning_policy: str
    accounts: list[Account]


class Overview(BaseModel):
    root: str
    total: int
    people: list[Person]


def utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value else None


def account_status(target: User | None) -> str:
    if target is None:
        return "missing"
    if not target.enabled:
        return "disabled"
    if target.suspended:
        return "suspended"
    return "expired" if target.expired else "active"


def access_state(link: Entitlement, target_status: str) -> str:
    if link.disabled_at:
        return "disabled"
    if link.expires_at and link.expires_at <= now():
        return "expired"
    if not link.principal.is_active:
        return "user_disabled"
    if target_status != "active":
        return "target_unavailable"
    if link.effective:
        return "active"
    if link.provisioning_job and link.provisioning_job.status in {"pending", "running"}:
        return "provisioning"
    return "blocked"


def access_paths(target: User | None, root: str, effective: bool) -> list[FolderAccess]:
    if not target:
        return []
    folders: dict[str, FolderAccess] = {}
    for role in sorted(target.roles, key=lambda r: r.name):
        if not role.enabled or role.retired or role.delete_job_id:
            continue
        for grant in role.permission_grants:
            folder = grant.folder
            if (not grant.access_enabled or not folder or not folder.enabled or folder.retired
                    or folder.retirement_job_id or not folder.path.startswith(root + "/")):
                continue
            permission = canonical_permission(grant.permission.value)
            entry = folders.setdefault(folder.id, FolderAccess(
                id=folder.id, path=folder.path.removeprefix(root), permission=permission,
                effective=effective, sources=[]))
            entry.sources.append(Source(grant_id=grant.id, role_id=role.id, role=role.name, permission=permission,
                                        expires_at=grant.expiry_utc))
            entry.permission = highest_permission((entry.permission, permission))
    return sorted(folders.values(), key=lambda f: f.path)


def credential_state(key: KeyInfo, installation: Progress | None, settings: Settings, active: bool) -> str:
    if key.expires_at <= now():
        return "expired"
    if key.revoked_at or not key.enabled:
        return "revoked"
    if not active:
        return "unavailable"
    if (key.host, key.port) != (settings.portal_host, settings.portal_port) or key.current_format is False:
        return "rotation_required"
    if not installation or not installation.total or installation.status in {"failed","cancelled","retired","rejected"}:
        return "failed"
    if installation.applied < installation.total:
        return "approval" if installation.waiting else "pending"
    if key.origin == "imported":
        return "imported"
    if key.downloaded_at:
        return "downloaded"
    return "ready" if key.current_format else "unavailable"


def account(link: Entitlement, root: str, settings: Settings, counts: dict[str, int],
            keys: list[KeyInfo], jobs: dict[str, Progress]) -> Account:
    target = link.target
    status = account_status(target)
    access = access_state(link, status)
    active = access == "active"
    credential = Credential(status="none" if active else "unavailable")
    if keys:
        key = keys[0]
        install = jobs.get(key.installation)
        credential = Credential(origin=key.origin, status=credential_state(key, install, settings, active),
                                fingerprint=key.fingerprint, expires_at=utc(key.expires_at),
                                issued_at=utc(key.issued_at), downloaded_at=utc(key.downloaded_at),
                                installation=install)
    removal_ids = dict.fromkeys([link.removal_job_id, *(k.removal for k in keys)])
    return Account(target_id=target.id if target else None, username=link.target_name, target_status=status,
                   target_expires_on=target.expires_on if target else None, access=access, expires_at=utc(link.expires_at),
                   other_assignments=max(0, counts.get(target.id, 0) - 1) if target else 0,
                   folders=access_paths(target, root, active), credential=credential,
                   provisioning=jobs.get(link.provisioning_job_id or ""),
                   removals=[jobs[j] for j in removal_ids if j and j in jobs])


def overview(db: Session, settings: Settings, search: str, state: Filter, offset: int, limit: int,
             focus: tuple[Subject, str] | None = None) -> Overview:
    repo = OverviewRepository(db)
    root = db.info["root_path"]
    grant_folder = repo.grant_folder(focus[1]) if focus and focus[0] == "grant" else None
    matching = repo.focused_links(*focus) if focus else None
    people, total = repo.people(search.strip(), state, offset, limit, focus, matching)
    if not people:
        return Overview(root=root, total=total, people=[])
    links = repo.entitlements([person.id for person, _, _ in people])
    if matching is not None:
        allowed = set(matching)
        links = [link for link in links if link.id in allowed]
    counts = repo.assignment_counts({link.target_id for link in links if link.target_id})
    keys = repo.keys([link.id for link in links])
    job_ids = {j for link in links for j in (link.provisioning_job_id, link.removal_job_id) if j}
    for history in keys.values():
        job_ids.add(history[0].installation)
        job_ids.update(k.removal for k in history if k.removal)
    jobs = repo.progress(job_ids)
    accounts: dict[str, list[Account]] = defaultdict(list)
    for link in links:
        row = account(link, root, settings, counts, keys.get(link.id, []), jobs)
        if focus and focus[0] in {"role", "folder", "grant"}:
            kind, identifier = focus
            if kind == "role":
                row.folders = [f for f in row.folders if any(src.role_id == identifier for src in f.sources)]
            else:
                folder_id = identifier if kind == "folder" else grant_folder
                row.folders = [f for f in row.folders if f.id == folder_id]
        accounts[link.principal_id].append(row)
    return Overview(root=root, total=total, people=[
        Person(id=p.id, username=p.username, active=p.is_active, enrollment_policy=policy, provisioning_policy=method, accounts=accounts[p.id])
        for p, policy, method in people
    ])
