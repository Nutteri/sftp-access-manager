"""Root-scoped role dependency snapshots and durable retirement guards."""
from hashlib import sha256
import json
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.core.validators import validate_linux_group_name
from sftp_access_manager.database.models import Folder, Job, JobAction, Role
from sftp_access_manager.database.repositories import RoleRepository


def dependencies(db: Session, role: Role) -> dict[str, int]:
    return {
        "members": len(role.users),
        "grants": len(role.permission_grants),
        "owned_folders": len(db.scalars(select(Folder.id).where(Folder.group == role.linux_group)).all()),
    }


def preview(db: Session, role: Role) -> dict[str, object]:
    counts = dependencies(db, role)
    state = [role.id, role.root_id, role.name, role.linux_group, role.description, role.enabled,
             role.managed_gid, role.delete_job_id, role.updated_at.isoformat(), counts,
             sorted(user.id for user in role.users), sorted(grant.id for grant in role.permission_grants)]
    return {**counts, "preview_token": sha256(json.dumps(state).encode()).hexdigest()}


def deletion(role: Role, root: str) -> PlannedAction:
    return PlannedAction(
        kind=ActionKind.DELETE_GROUP, description=f"Retire role {role.name} and remove empty group {role.linux_group}",
        parameters={"group": role.linux_group, "role_id": role.id, "gid": role.managed_gid,
                    "managed_root": root, "resource_scope": root, "resource_id": role.id},
        destructive=True, requires_approval=True,
    )


def validate_delete(action: PlannedAction, roots: tuple[str, ...]) -> None:
    p = action.parameters
    gid = p.get("gid")
    if (set(p) != {"group", "role_id", "gid", "managed_root", "resource_scope", "resource_id"}
            or not action.destructive or not action.requires_approval
            or not isinstance(p["group"], str) or not validate_linux_group_name(p["group"]).startswith("sftp_")
            or not isinstance(p["role_id"], str) or not p["role_id"] or p["role_id"] != p["resource_id"]
            or p["managed_root"] not in roots or p["resource_scope"] != p["managed_root"]
            or (gid is not None and (type(gid) is not int or not 1000 <= gid < 65534))):
        raise ValueError("Invalid group retirement action")


def retiring_role(db: Session, action: PlannedAction, record: JobAction, root: str) -> Role:
    validate_delete(action, (root,))
    role = RoleRepository(db).lock(action.parameters["role_id"])
    job = db.get(Job, record.job_id)
    if (not role or not job or not role.root_id or role.root_id != db.info.get("root_id")
            or job.root_id != role.root_id or job.dry_run or job.payload.get("operation") != "delete_role"
            or role.enabled or role.delete_job_id != job.id or record.lifecycle_closed
            or action != deletion(role, root) or any(dependencies(db, role).values())):
        raise ValueError("Stale or unauthorized role retirement")
    return role
