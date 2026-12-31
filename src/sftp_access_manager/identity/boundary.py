"""Bind one unit of work to one registered root, including lazy relationship loads."""
from sqlalchemy import event, select
from sqlalchemy.orm import ORMExecuteState, Session, with_loader_criteria

from sftp_access_manager.database.models import (
    EndUserRoot, Entitlement, Folder, InboundAuthorizedKey, Job, JobAction, ManagedSftpRoot, PermissionGrant, Principal, Role, ServiceAccountIdentityKey, User,
)
from sftp_access_manager.database.models.identity import RootOwned
from sftp_access_manager.rbac.scopes import path_scope_contains


class BoundaryViolation(ValueError):
    """The operation would cross a customer boundary."""


def bind_root(db: Session, root: ManagedSftpRoot) -> None:
    root_id, path = root.id, root.path
    if "root_id" in db.info:
        if db.info["root_id"] != root_id:
            raise BoundaryViolation("Cannot switch roots during a transaction")
        return
    db.info.update(root_id=root_id, root_path=path)

    @event.listens_for(db, "do_orm_execute")
    def constrain(state: ORMExecuteState) -> None:
        if state.is_select or state.is_update or state.is_delete:
            users = select(User.id).where(User.root_id == root_id)
            jobs = select(Job.id).where(Job.root_id == root_id)
            state.statement = state.statement.options(
                with_loader_criteria(RootOwned, lambda model: model.root_id == root_id,
                                     include_aliases=True, propagate_to_loaders=False),
                with_loader_criteria(JobAction, JobAction.job_id.in_(jobs), include_aliases=True,
                                     propagate_to_loaders=False),
                *(with_loader_criteria(model, model.user_id.in_(users), include_aliases=True,
                                       propagate_to_loaders=False)
                  for model in (InboundAuthorizedKey, ServiceAccountIdentityKey)),
            )

    @event.listens_for(db, "before_flush")
    def stamp(session: Session, context: object, instances: object) -> None:
        for record in session.new | session.dirty | session.deleted:
            if isinstance(record, RootOwned):
                if record in session.new and record.root_id is None:
                    record.root_id = root_id
                if record.root_id != root_id:
                    raise BoundaryViolation("Unowned resource")
            if record in session.deleted:
                continue
            if isinstance(record, Folder) and (record.path.startswith("//") or not path_scope_contains(path, record.path)):
                raise BoundaryViolation("Folder outside selected root")
            if isinstance(record, Job) and record.payload.get("managed_root", path) != path:
                raise BoundaryViolation("Job outside selected root")
            if isinstance(record, Job) and record in session.new:
                from sftp_access_manager.identity.reconciliation import WORKFLOWS, require_job_accounts
                if record.payload.get("workflow") in WORKFLOWS:
                    actor = session.info.get("review_actor")
                    if not isinstance(actor, Principal):
                        raise BoundaryViolation("Authenticated reconciliation requester required")
                    require_job_accounts(session, actor, record)
            if isinstance(record, JobAction) and record.managed_root and record.managed_root != path:
                raise BoundaryViolation("Action outside selected root")
            if isinstance(record, (User, Role, PermissionGrant, Entitlement, JobAction, InboundAuthorizedKey, ServiceAccountIdentityKey)):
                validate_links(session, record, root_id)


def validate_links(db: Session, record: object, root_id: str) -> None:
    """Check changed ownership links, including direct foreign key writes."""
    from sqlalchemy import inspect

    state = inspect(record)
    links: list[tuple[type[RootOwned], str]] = []
    if isinstance(record, User):
        links.append((Folder, "sftp_root_folder_id"))
    elif isinstance(record, PermissionGrant):
        links.extend(((Folder, "folder_id"), (Role, "role_id")))
    elif isinstance(record, Entitlement):
        links.extend(((User, "target_id"), (Job, "provisioning_job_id")))
        if record in db.new or state.attrs.principal_id.history.has_changes():
            membership = db.get(EndUserRoot, record.principal_id)
            if not membership or membership.root_id != root_id:
                raise BoundaryViolation("Invalid human identity for root")
    elif isinstance(record, JobAction):
        links.append((Job, "job_id"))
    elif isinstance(record, (InboundAuthorizedKey, ServiceAccountIdentityKey)):
        links.append((User, "user_id"))
        if isinstance(record, InboundAuthorizedKey) and record.entitlement_id:
            grant = db.get(Entitlement, record.entitlement_id)
            if not grant or grant.root_id != root_id or grant.target_id != record.user_id:
                raise BoundaryViolation("Credential ownership mismatch")
    for model, field in links:
        for identifier in state.attrs[field].history.added:
            if identifier and db.scalar(select(model.root_id).where(model.id == identifier)) != root_id:
                raise BoundaryViolation("Invalid resource link")
    for relation in state.mapper.relationships:
        for other in state.attrs[relation.key].history.added:
            if isinstance(other, RootOwned) and other.root_id != root_id and other not in db.new:
                raise BoundaryViolation("Invalid relationship")


def bind_worker(db: Session, path: str) -> None:
    """Enforce a registered path for worker commands after installation."""
    root = db.scalar(select(ManagedSftpRoot).where(ManagedSftpRoot.path == path))
    if root:
        bind_root(db, root)
    elif db.scalar(select(ManagedSftpRoot.id).limit(1)):
        raise BoundaryViolation("Worker root is not registered")


def bind_job(db: Session, job: Job | None, allowed: tuple[str, ...]) -> str | None:
    if not job or not job.root_id:
        if db.scalar(select(ManagedSftpRoot.id).limit(1)):
            raise BoundaryViolation("Cannot execute an unowned job")
        return None
    root = db.get(ManagedSftpRoot, job.root_id)
    if not root or root.path not in allowed or job.payload.get("managed_root") != root.path:
        raise BoundaryViolation("Job root mismatch")
    bind_root(db, root)
    return root.path
