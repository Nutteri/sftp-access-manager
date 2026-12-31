"""Account workflow authorization inside the selected root ownership transaction."""
from datetime import timedelta

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import AuditEvent, Job, ManagedSftpRoot, Principal, User
from sftp_access_manager.database.models.ownership import Member, Responsibility, Team
from sftp_access_manager.database.repositories import AdministrativeRoleAssignmentRepository
from sftp_access_manager.identity.auth import now
from sftp_access_manager.identity.ownership import Key, OwnershipDenied, dependencies, manages, require_connected
from sftp_access_manager.rbac.authorization import AuthorizationService
from sftp_access_manager.rbac.permissions import JOB_CREATE, PRINCIPAL_READ, RECONCILE_PLAN_READ

DENIED = "reconciliation.ownership_denied"
WORKFLOWS = ("user_reconcile", "bulk_user_reconcile")


def require_accounts(db: Session, actor: Principal, ids: list[str]) -> None:
    root = db.info.get("root_id")
    if not root:
        if db.scalar(select(ManagedSftpRoot.id).limit(1)):
            raise OwnershipDenied("Select an assigned root")
        return  # Uncommissioned databases have no root ownership registry.
    if manages(db, actor) or not db.scalar(select(Team.id).where(Team.root_id == root).limit(1)):
        return
    allowed = set(db.scalars(select(Member.team_id).where(
        Member.root_id == root, Member.principal_id == actor.id)))
    owners: dict[Key, str | None] = {(r.kind, r.resource_id): r.team_id for r in
                                      db.scalars(select(Responsibility).where(Responsibility.root_id == root))}
    require_connected([("account", identifier) for identifier in ids], owners, dependencies(db), allowed)


def require_job_accounts(db: Session, actor: Principal, job: Job) -> None:
    """Validate persisted selections, including earlier jobs that lack ownership proof."""
    payload = job.payload
    workflow = payload.get("workflow")
    if workflow not in WORKFLOWS:
        return
    single = workflow == "user_reconcile"
    ids = [payload.get("user_id")] if single else payload.get("user_ids")
    names = [payload.get("username")] if single else payload.get("usernames")
    unexpected = ("user_ids", "usernames") if single else ("user_id", "username")
    root = db.info["root_id"]
    path = db.info["root_path"]
    if (job.root_id != root or payload.get("managed_root") != path or any(k in payload for k in unexpected)
            or not isinstance(ids, list) or not isinstance(names, list) or not ids or len(ids) != len(names)
            or not all(isinstance(v, str) and v for v in ids + names) or len(set(ids)) != len(ids)):
        raise OwnershipDenied("Invalid reconciliation selection")
    users = dict(db.execute(select(User.id, User.username).where(
        User.root_id == root, User.id.in_(ids))).all())
    if any(users.get(i) != name for i, name in zip(ids, names, strict=True)):
        raise OwnershipDenied("Account selection changed")
    auth = AuthorizationService(AdministrativeRoleAssignmentRepository(db))
    if not all(auth.can(actor, permission, path).allowed
               for permission in (PRINCIPAL_READ, RECONCILE_PLAN_READ, JOB_CREATE)):
        raise OwnershipDenied("Reconciliation permission required")
    require_accounts(db, actor, ids)


def record_denial(db: Session, root: str, actor: str, identifier: str, operation: str, count: int) -> None:
    """Independent transaction, at most one event per actor, root and operation per minute."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                   {"key": f"reconciliation-denial:{root}:{identifier}:{operation}"})
    if db.scalar(select(AuditEvent.id).where(
            AuditEvent.root_id == root, AuditEvent.action == DENIED, AuditEvent.actor == actor,
            AuditEvent.target_type == operation, AuditEvent.timestamp >= now() - timedelta(minutes=1)).limit(1)):
        return
    db.add(AuditEvent(root_id=root, actor=actor, action=DENIED, target_type=operation,
                      result="denied", details={"actor_id": identifier, "selection_count": count,
                                                "reason": "insufficient_ownership"}))
