"""Plan one access request against current desired state, without provisioning."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import PurePosixPath

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from sftp_access_manager.core.onboarding import Access, Defaults, Intent, suggest
from sftp_access_manager.core.validators import validate_managed_folder_path
from sftp_access_manager.database.models import (
    EndUserRoot, Entitlement, Folder, PermissionGrant, Principal, Role, User,
)
from sftp_access_manager.database.repositories.access_requests import RequestRepository
from sftp_access_manager.identity.lifecycle import end_users


def usable(role: Role) -> bool:
    return role.enabled and not role.retired and not role.delete_job_id and role.linux_group.startswith("sftp_")


def exact(role: Role, item: Access) -> bool:
    if not usable(role) or not item.folder_id or item.expires_at or len(role.permission_grants) != 1:
        return False
    grant = role.permission_grants[0]
    return (grant.folder_id == item.folder_id and grant.access_enabled and not grant.expires_at
            and not grant.recursive and grant.permission.value == item.permission)


def folder_path(db: Session, item: Access, policy: Defaults) -> str:
    root = db.info["root_path"]
    if item.folder_id:
        folder = db.scalar(select(Folder).where(Folder.id == item.folder_id))
        if not folder or not folder.enabled or folder.retired or folder.retirement_job_id:
            raise ValueError("Folder unavailable")
        path = folder.path
    else:
        if not item.new_path or str(PurePosixPath(item.new_path).parent) != policy.parent:
            raise ValueError("Use a direct child of the configured provisioning parent")
        path = root + item.new_path
        if db.scalar(select(Folder.id).where(Folder.path == path)):
            raise ValueError("Folder path already registered or retired")
    if len(path) > 4096 or str(validate_managed_folder_path(path, managed_root=root)) != path:
        raise ValueError("Invalid folder path")
    return path


def preview(db: Session, repository: RequestRepository, intent: Intent, defaults: Defaults,
            revision: int, version: int) -> dict[str, object]:
    root = db.info["root_path"]
    if not (intent.new_person or intent.person_id) or not intent.access:
        raise ValueError("Select an end user and at least one folder")
    provisioning = intent.provisioning_policy or "generate"
    enrollment = intent.enrollment_policy or defaults.enrollment_policy
    if intent.person_id:
        matches = end_users(db, intent.person_id)
        membership = db.get(EndUserRoot, intent.person_id)
        if not matches or not matches[0].is_active or not membership or membership.root_id != repository.root_id:
            raise ValueError("End user unavailable")
        name = matches[0].username
        provisioning = membership.provisioning_policy
        enrollment = membership.enrollment_policy
    else:
        name = str(intent.new_person)
        if db.scalar(select(Principal.id).where(Principal.username == name)):
            raise ValueError("Username unavailable")
    now = datetime.now(UTC)
    deadline = intent.entitlement_expires_at
    if deadline and deadline <= now:
        raise ValueError("Entitlement expiry must be in the future")
    targets, names = repository.occupied()
    inherited: dict[str, str] = {}
    warnings: list[str] = []
    others = 0
    dependencies: list[str] = []
    if intent.target_id:
        target = db.scalar(select(User).where(User.id == intent.target_id))
        if not target or not target.access_enabled:
            raise ValueError("Target unavailable")
        username = target.username
        for entitlement in db.scalars(select(Entitlement).where(
                Entitlement.target_id == target.id, Entitlement.deleted_at.is_(None))):
            if entitlement.principal_id == intent.person_id:
                raise ValueError("This entitlement already exists")
            dependencies.append(entitlement.id)
            if entitlement.effective:
                others += 1
        for role in target.roles:
            for grant in role.permission_grants:
                dependencies.append(grant.id)
                if grant.access_enabled:
                    path = grant.folder.path.removeprefix(root)
                    if inherited.get(path) != "write":
                        inherited[path] = "read" if grant.permission.value == "read" else "write"
        warnings.append("Existing target access is inherited. Changes affect all users of this account.")
    else:
        username = intent.new_target or suggest(name, "_sftp", 32, targets, repository.root_id + name)
        if username in targets:
            raise ValueError("Target username unavailable")
    roles = list(db.scalars(select(Role).options(selectinload(Role.permission_grants)).order_by(Role.name)))
    paths: set[str] = set()
    plans: list[dict[str, object]] = []
    for item in intent.access:
        if item.expires_at and (item.expires_at <= now or (deadline and item.expires_at > deadline)):
            raise ValueError("Folder expiry must be in the future and within the entitlement")
        path = folder_path(db, item, defaults).removeprefix(root)
        if path in paths:
            raise ValueError("Duplicate folder")
        paths.add(path)
        if path in inherited and (item.expires_at or inherited[path] != item.permission):
            raise ValueError("Conflicting existing access. Review the target or use a dedicated account")
        if item.expires_at and intent.target_id and path not in inherited:
            raise ValueError("Use a dedicated target for individually expiring access")
        match = next((role for role in roles if (not item.role_id or role.id == item.role_id)
                      and exact(role, item)), None)
        if item.role_id and not match:
            raise ValueError("Role unavailable or not an exact match")
        row: dict[str, object] = {"path": path, "folder_id": item.folder_id, "permission": item.permission,
                                 "expires_at": item.expires_at.isoformat() if item.expires_at else None}
        if path in inherited:
            if item.role_id:
                raise ValueError("Access already inherited")
            row["operation"] = "inherited"
        elif match:
            row.update(operation="assign_role", role_id=match.id, role=match.name, linux_group=match.linux_group)
        else:
            role_name = suggest(PurePosixPath(path).name, "_rw" if item.permission == "write" else "_ro",
                                27, names, repository.root_id + path + item.permission)
            names.add(role_name)
            row.update(operation="create_role_and_grant", role=role_name, linux_group="sftp_" + role_name)
        if not item.folder_id:
            row["new_folder"] = defaults.model_dump(include={"owner", "group", "mode"})
        plans.append(row)
    blockers: list[str] = []
    if defaults.parent == "/" and any(item.new_path for item in intent.access):
        blockers.append("Choose a prepared subdirectory instead of the jail root")
    if any(item.new_path for item in intent.access) and not defaults.owner:
        blockers.append("Configure folder owner and group for this root before provisioning")
    if any(item.expires_at for item in intent.access) and not intent.justification:
        blockers.append("Provide a reason for temporary folder access")
    result: dict[str, object] = {
        "root": root, "version": version, "defaults_version": revision, "person": name,
        "provisioning_policy": provisioning, "enrollment_policy": enrollment, "target": username, "create_target": not intent.target_id,
        "create_person": not intent.person_id, "access": plans, "inherited": inherited,
        "existing_end_users": others, "warnings": warnings, "blockers": blockers, "host_verification_required": True,
    }
    encoded = json.dumps([intent.model_dump(mode="json"), result, sorted(dependencies)], sort_keys=True)
    result["digest"] = sha256(encoded.encode()).hexdigest()
    return result
