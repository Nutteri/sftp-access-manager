"""Superuser changes to administrator authority across registered roots."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import (
    AdministratorRoot, AuditEvent, DbPrincipalType, ManagedSftpRoot, Principal,
)
from sftp_access_manager.database.models.ownership import Member, Team
from sftp_access_manager.database.repositories import (
    AdministrativeRoleAssignmentRepository, AdministrativeRoleRepository, AdministrativeScopeRepository,
)
from sftp_access_manager.identity.auth import audit, invalidate
from sftp_access_manager.rbac.bootstrap import PLATFORM_ADMIN, SYSTEM_ROLE_PERMISSIONS


@dataclass(frozen=True)
class Grant:
    root_id: str
    role: str
    team_ids: tuple[str, ...] = ()


class StaleDelegation(ValueError):
    pass


def snapshot(db: Session, target: Principal) -> tuple[list[Grant], str | None]:
    paths = {path: identifier for path, identifier in db.execute(select(ManagedSftpRoot.path, ManagedSftpRoot.id)
                 .join(AdministratorRoot).where(AdministratorRoot.principal_id == target.id))}
    assignments = AdministrativeRoleAssignmentRepository(db).list_for_principal(target.id, active_only=True)
    members = list(db.scalars(select(Member).where(Member.principal_id == target.id))) if paths else []
    grants = []
    for row in assignments:
        root = paths.pop(row.scope.scope_value, None)
        if (not root or not row.role.is_system_role or not row.role.is_active
                or row.role.name not in SYSTEM_ROLE_PERMISSIONS
                or AdministrativeScopeRepository(db).get_by_value(scope_value=row.scope.scope_value) != row.scope):
            return [], None
        grants.append(Grant(root, row.role.name, tuple(sorted(m.team_id for m in members if m.root_id == root))))
    if paths:
        return [], None
    grants.sort(key=lambda g: g.root_id)
    state = [target.id, sorted(a.id for a in assignments), [asdict(g) for g in grants]]
    return grants, sha256(json.dumps(state).encode()).hexdigest()


def renew(db: Session, target: Principal, path: str | None = None) -> None:
    """Reissue existing assignments so earlier reviews cannot revive after restoration."""
    repo = AdministrativeRoleAssignmentRepository(db)
    for row in repo.list_for_principal(target.id, active_only=True):
        if path is None or row.scope.scope_value == path:
            repo.revoke(row)
            repo.create(principal=target, role=row.role, scope=row.scope, assigned_by_principal=row.assigned_by_principal)


def delegate(db: Session, actor: Principal, target: Principal, ids: list[str],
             grants: list[Grant] | None = None, version: str | None = None, *, creating: bool = False) -> None:
    if (actor.principal_type != DbPrincipalType.SUPERUSER or not actor.is_active
            or target.principal_type != DbPrincipalType.ADMINISTRATIVE_USER or target.deleted_at):
        raise ValueError("Only the superuser may delegate to administrators")
    roots = list(db.scalars(select(ManagedSftpRoot).where(ManagedSftpRoot.id.in_(ids))))
    if not ids or len(roots) != len(ids):
        raise ValueError("Select distinct registered roots")
    retained = set(db.scalars(select(AdministratorRoot.root_id).where(AdministratorRoot.principal_id == target.id)))
    if db.get_bind().dialect.name == "postgresql":
        for identifier in sorted(retained.union(ids)):
            db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                       {"key": "ownership:" + identifier})
    before, current = snapshot(db, target)
    if current is None:
        raise ValueError("Review unsupported assignments before editing this administrator")
    previous = {g.root_id: g for g in before}
    if grants is None:
        if version or any(g.role != PLATFORM_ADMIN for g in before):
            raise ValueError("Explicit role selection required")
        grants = [previous.get(i, Grant(i, PLATFORM_ADMIN)) for i in ids]
    elif not creating and version != current:
        raise StaleDelegation("Delegation changed. Refresh and review the current roles and teams")
    if sorted(g.root_id for g in grants) != sorted(ids):
        raise ValueError("Choose one role per selected root")
    desired = {g.root_id: g for g in grants}
    roles = {}
    scopes = {}
    for root in roots:
        grant = desired[root.id]
        role = AdministrativeRoleRepository(db).get_by_name(grant.role)
        scope = AdministrativeScopeRepository(db).get_by_value(scope_value=root.path)
        if not scope or grant.role not in SYSTEM_ROLE_PERMISSIONS or not role or not role.is_system_role or not role.is_active:
            raise ValueError("Choose an active system role and registered scope")
        if grant.team_ids and len(list(db.scalars(select(Team.id).where(
                Team.root_id == root.id, Team.id.in_(grant.team_ids))))) != len(grant.team_ids):
            raise ValueError("Choose distinct teams belonging to this root")
        roles[root.id], scopes[root.id] = role, scope
    if previous == desired:
        return
    assignments = AdministrativeRoleAssignmentRepository(db)
    keep = {scopes[i].id for i in previous.keys() & desired.keys() if previous[i] == desired[i]}
    for assignment in assignments.list_for_principal(target.id, active_only=True):
        if assignment.scope_id not in keep:
            assignments.revoke(assignment)
    for old in before:
        remove = set(old.team_ids) - set(desired[old.root_id].team_ids if old.root_id in desired else ())
        if remove:
            db.execute(delete(Member).where(Member.principal_id == target.id, Member.root_id == old.root_id,
                                             Member.team_id.in_(remove)))
    db.execute(delete(AdministratorRoot).where(AdministratorRoot.principal_id == target.id,
                                              AdministratorRoot.root_id.not_in(ids)))
    for i in ids:
        if i not in retained:
            db.add(AdministratorRoot(principal_id=target.id, root_id=i))
        if scopes[i].id not in keep:
            assignments.create(principal=target, role=roles[i], scope=scopes[i], assigned_by_principal=actor)
    db.flush()
    for i, grant in desired.items():
        for team in set(grant.team_ids) - set(previous[i].team_ids if i in previous else ()):
            db.add(Member(root_id=i, team_id=team, principal_id=target.id))
    for root_id in sorted(retained.union(ids)):
        if previous.get(root_id) != desired.get(root_id):
            db.add(AuditEvent(root_id=root_id, actor=actor.username, action="administrator.delegation",
                              target_type="principal", target_id=target.id, result="success",
                              details={"actor_id": actor.id, "administrator": target.username,
                                       "before": asdict(previous[root_id]) if root_id in previous else None,
                                       "after": asdict(desired[root_id]) if root_id in desired else None}))
    invalidate(db, target)
    audit(db, actor, "administrator_roots_assigned", target, root_ids=ids, actor_id=actor.id,
          before=[asdict(g) for g in before], after=[asdict(g) for g in grants])
    db.flush()
