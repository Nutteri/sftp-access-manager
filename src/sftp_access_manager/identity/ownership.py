"""Supplement root permissions with business ownership in management writes."""
from collections import defaultdict
from sqlalchemy import event, inspect, select, text
from sqlalchemy.orm import Session

from sftp_access_manager.database.base import new_id
from sftp_access_manager.database.models import (
    AdministratorRoot, AuditEvent, DbPrincipalType, EndUserRoot, Entitlement, Folder, InboundAuthorizedKey, Job,
    PasswordCredential, PermissionGrant, Principal, Role, ServiceAccountIdentityKey, User, user_roles,
)
from sftp_access_manager.database.models.ownership import Member, Responsibility, Team
from sftp_access_manager.database.repositories import AdministrativeRoleAssignmentRepository
from sftp_access_manager.rbac.authorization import AuthorizationService
from sftp_access_manager.rbac.permissions import ROOT_CONFIGURE

Key = tuple[str, str]


class OwnershipDenied(Exception):
    """No authority over one or more affected resources."""


def manages(db: Session, actor: Principal) -> bool:
    return AuthorizationService(AdministrativeRoleAssignmentRepository(db)).can(
        actor, ROOT_CONFIGURE, db.info["root_path"]).allowed


def resources(db: Session) -> dict[Key, str]:
    result = {("end user", p.id): p.username for p in db.scalars(
        select(Principal).join(EndUserRoot, EndUserRoot.principal_id == Principal.id)
        .where(EndUserRoot.root_id == db.info["root_id"], Principal.deleted_at.is_(None)))}
    result.update({("account", u.id): u.username for u in db.scalars(select(User))})
    result.update({("role", r.id): r.name for r in db.scalars(select(Role).where(Role.retired.is_(False)))})
    result.update({("folder", f.id): f.path for f in db.scalars(select(Folder).where(Folder.retired.is_(False)))})
    return result


def dependencies(db: Session) -> dict[Key, set[Key]]:
    graph: dict[Key, set[Key]] = defaultdict(set)

    def link(left: Key, right: Key) -> None:
        graph[left].add(right)
        graph[right].add(left)

    for user, role in db.execute(select(User.id, Role.id).select_from(User)
            .join(user_roles, user_roles.c.user_id == User.id).join(Role, Role.id == user_roles.c.role_id)):
        link(("account", user), ("role", role))
    for account, home in db.execute(select(User.id, User.sftp_root_folder_id)):
        if home:
            link(("account", account), ("folder", home))
    for role, folder in db.execute(select(PermissionGrant.role_id, PermissionGrant.folder_id)):
        link(("role", role), ("folder", folder))
    for person, target in db.execute(select(Entitlement.principal_id, Entitlement.target_id)
                                     .where(Entitlement.deleted_at.is_(None))):
        if target:
            link(("end user", person), ("account", target))
    return graph


def require_connected(keys: list[Key], owners: dict[Key, str | None],
                      graph: dict[Key, set[Key]], allowed: set[str]) -> None:
    """Visit each connected resource once, even when selected accounts overlap."""
    todo = list(keys)
    seen: set[Key] = set()
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        if owners.get(current) not in allowed:
            raise OwnershipDenied("Team authority required for all connected resources")
        todo.extend(graph.get(current, ()))


def bind_ownership(db: Session, actor: Principal, selected: str | None,
                   params: dict[str, str], root_job: bool) -> None:
    root = db.info["root_id"]
    # Serialize transfer decisions, team edits and management writes in one root.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                   {"key": "ownership:" + root})
    teams = set(db.scalars(select(Team.id)))
    if not teams and selected is None:
        return
    privileged = manages(db, actor)
    allowed = teams if privileged else set(db.scalars(
        select(Member.team_id).where(Member.principal_id == actor.id)))
    if selected and privileged:
        active = select(AdministratorRoot.principal_id).join(Principal, Principal.id == AdministratorRoot.principal_id).where(
            AdministratorRoot.root_id == root, Principal.is_active.is_(True), Principal.deleted_at.is_(None))
        if not db.scalar(select(Member.principal_id).where(Member.team_id == selected, Member.principal_id.in_(active))):
            raise OwnershipDenied("Team needs active administrators")
    if selected is not None and selected not in allowed:
        raise OwnershipDenied("Select a team assigned in this root")
    if not selected and not privileged and len(allowed) == 1:
        selected = next(iter(allowed))
    if privileged and not selected:
        return
    if root_job and not privileged:
        raise OwnershipDenied("Root-wide jobs require a root administrator")
    owners: dict[Key, str | None] = {(row.kind, row.resource_id): row.team_id for row in db.scalars(select(Responsibility))}
    graph = dependencies(db) if not privileged else {}

    def check(key: Key) -> None:
        if privileged:
            return
        require_connected([key], owners, graph, allowed)

    for kind, field in (("role", "role_id"), ("folder", "folder_id"), ("account", "user_id")):
        if field in params:
            check((kind, params[field]))

    def create(kind: str, identifier: str) -> None:
        if not selected:
            raise OwnershipDenied("Select an accountable team for new resources")
        owners[kind, identifier] = selected
        db.add(Responsibility(root_id=root, kind=kind, resource_id=identifier, team_id=selected))
        db.add(AuditEvent(root_id=root, actor=actor.username, action="ownership.assigned",
                          target_type=kind, target_id=identifier, result="success",
                          details={"actor_id": actor.id, "team_id": selected}))

    @event.listens_for(db, "before_flush")
    def enforce(session: Session, context: object, instances: object) -> None:
        changed = session.new | session.dirty | session.deleted
        for row in session.new:
            if isinstance(row, EndUserRoot):
                create("end user", row.principal_id)
            if isinstance(row, (User, Role, Folder)):
                row.id = row.id or new_id()
                create("account" if isinstance(row, User) else "role" if isinstance(row, Role) else "folder", row.id)
        for row in changed:
            if isinstance(row, User):
                check(("account", row.id))
                history = inspect(row).attrs.roles.history
                for role in (*history.added, *history.deleted):
                    check(("role", role.id))
                for folder in inspect(row).attrs.sftp_root_folder.history.added:
                    if folder:
                        check(("folder", folder.id))
                if row.sftp_root_folder_id:
                    check(("folder", row.sftp_root_folder_id))
            elif isinstance(row, Role):
                check(("role", row.id))
            elif isinstance(row, Folder):
                check(("folder", row.id))
            elif isinstance(row, Principal) and row.principal_type == DbPrincipalType.END_USER and row not in session.new:
                check(("end user", row.id))
            elif isinstance(row, (PasswordCredential, EndUserRoot)) and row not in session.new:
                check(("end user", row.principal_id))
            elif isinstance(row, Entitlement):
                check(("end user", row.principal_id))
                if row.target_id:
                    check(("account", row.target_id))
            elif isinstance(row, PermissionGrant):
                check(("role", row.role_id or row.role.id))
                check(("folder", row.folder_id or row.folder.id))
            elif isinstance(row, (InboundAuthorizedKey, ServiceAccountIdentityKey)):
                check(("account", row.user_id or row.user.id))
            elif isinstance(row, Job) and row in session.new:
                resources_used = row.payload.get("resources")
                if not isinstance(resources_used, list):
                    continue
                for resource in resources_used:
                    if isinstance(resource, dict):
                        for kind in ("role", "folder"):
                            if identifier := resource.get(kind + "_id"):
                                check((kind, identifier))
