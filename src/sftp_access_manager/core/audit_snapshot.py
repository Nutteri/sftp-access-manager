"""Append an allowlisted, event-time policy diff in the administrator's transaction."""
from datetime import date
from enum import Enum

from sqlalchemy import event, inspect, select
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import (
    AuditEvent, Folder, PermissionGrant, Principal, Responsibility, Role, Team, User,
)

FIELDS = {
    User: ("username", "enabled", "suspended", "expires_on", "sftp_root_folder_id", "owner", "description"),
    Folder: ("path", "enabled", "retired", "description", "owner", "group", "mode"),
    Role: ("name", "enabled", "retired", "description"),
    PermissionGrant: ("role_id", "folder_id", "permission", "enabled", "expires_at", "recursive"),
}


def scalar(value: object) -> object:
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    return value


def capture_changes(db: Session, actor: Principal) -> None:
    root = db.info["root_id"]

    @event.listens_for(db, "before_flush")
    def associate(session: Session, context: object, instances: object) -> None:
        request_id = session.info.get("audit_request_id")
        if request_id:
            for row in session.new:
                if isinstance(row, AuditEvent):
                    row.metadata_json = {**(row.metadata_json or {}), "access_request_id": request_id}

    @event.listens_for(db, "after_flush")
    def record(session: Session, context: object) -> None:
        for row in session.new | session.dirty | session.deleted:
            if not isinstance(row, (User, Folder, Role, PermissionGrant)) or row.root_id != root:
                continue
            created, deleted = row in session.new, row in session.deleted
            state = inspect(row)
            before: dict[str, object] = {}
            after: dict[str, object] = {}
            for field in FIELDS[type(row)]:
                history = state.attrs[field].history
                if not created and not deleted and not history.has_changes():
                    continue
                if history.deleted:
                    before[field] = scalar(history.deleted[0])
                elif deleted and field in state.dict:
                    before[field] = scalar(state.dict[field])
                if not deleted and field in state.dict:
                    after[field] = scalar(state.dict[field])
            if isinstance(row, User):
                roles = state.attrs.roles.history
                for direction, changes in (("added", roles.added), ("removed", roles.deleted)):
                    for role in changes:
                        session.add(AuditEvent(root_id=root, actor=actor.username,
                            action=f"role_assignment.{direction}", target_type="user", target_id=row.id,
                            result="success", details={"root_path": session.info["root_path"], "actor_id": actor.id,
                                "username": row.username, "role_id": role.id, "role_name": role.name}))
            if not before and not after:
                continue
            if isinstance(row, User):
                kind, name = "account", row.username
            elif isinstance(row, Folder):
                kind, name = "folder", row.path
            elif isinstance(row, Role):
                kind, name = "role", row.name
            else:
                kind, name = "permission_grant", None
            resources = [("role", row.role_id), ("folder", row.folder_id)] if isinstance(row, PermissionGrant) else [(kind, row.id)]
            owners: list[dict[str, object]] = []
            for resource, identifier in resources:
                team = session.execute(select(Team.id, Team.name).join(Responsibility, Responsibility.team_id == Team.id)
                    .where(Team.root_id == root, Responsibility.root_id == root,
                           Responsibility.kind == resource, Responsibility.resource_id == identifier)).first()
                owners.append({"kind": resource, "resource_id": identifier, "team_id": team[0] if team else None,
                               "name": team[1] if team else "Root administrators"})
            operation = "created" if created else "deleted" if deleted else "changed"
            session.add(AuditEvent(root_id=root, actor=actor.username, action=f"policy.{kind}.{operation}",
                target_type=kind, target_id=row.id, result="success",
                details={"root_path": session.info["root_path"], "actor_id": actor.id, "resource_name": name,
                         "responsibility": owners, "before": before, "after": after}))
