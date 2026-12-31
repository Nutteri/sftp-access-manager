"""Database-only folder retirement. This module has no Linux operations."""
from hashlib import sha256
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.core.validators import validate_managed_folder_path
from sftp_access_manager.database.models import Folder, Job, JobAction
from sftp_access_manager.database.repositories import FolderRepository
from sftp_access_manager.errors.validation import ValidationError
from sftp_access_manager.rbac.action_scope import ActionReviewMetadata


def dependencies(db: Session, folder: Folder) -> dict[str, list[str]]:
    children = select(Folder.id).where(
        ~Folder.retired, Folder.path.startswith(folder.path + "/", autoescape=True))
    removals = select(JobAction.id).join(Job).where(
        JobAction.resource_scope == folder.path, JobAction.action_kind.in_(("remove_acl", "remove_default_acl")),
        ~Job.dry_run, Job.status != "cancelled", ~JobAction.lifecycle_closed,
        JobAction.apply_status.not_in(("applied", "cancelled")))
    return {
        "targets": sorted(user.id for user in folder.sftp_root_users),
        "grants": sorted(grant.id for grant in folder.permission_grants),
        "descendants": sorted(db.scalars(children)),
        "pending_removals": sorted(db.scalars(removals)),
    }


def preview(db: Session, folder: Folder) -> dict[str, object]:
    links = dependencies(db, folder)
    state = [folder.root_id, folder.id, folder.path, folder.owner, folder.group, folder.mode,
             folder.description, folder.enabled, folder.retirement_job_id, folder.updated_at.isoformat(), links]
    return {**{key: len(ids) for key, ids in links.items()},
            "preview_token": sha256(json.dumps(state).encode()).hexdigest()}


def retirement(folder: Folder, root: str) -> PlannedAction:
    return PlannedAction(
        kind=ActionKind.RETIRE_FOLDER,
        description=f"Deregister {folder.path} only. Preserve directory, files and permissions.",
        parameters={"path": folder.path, "folder_id": folder.id, "resource_id": folder.id,
                    "managed_root": root, "preserve_data": True},
        destructive=True, requires_approval=True,
    )


def validate_retirement(action: PlannedAction, review: ActionReviewMetadata, roots: tuple[str, ...]) -> None:
    p = action.parameters
    if (set(p) != {"path", "folder_id", "resource_id", "managed_root", "preserve_data"}
            or not action.destructive or not action.requires_approval or p["preserve_data"] is not True
            or not isinstance(p["folder_id"], str) or not p["folder_id"]
            or p["resource_id"] != p["folder_id"] or review.resource_id != p["folder_id"]
            or review.resource_type != "folder" or review.managed_root != p["managed_root"]
            or review.managed_root not in roots or review.resource_scope != p["path"]
            or not isinstance(p["path"], str)):
        raise ValueError("Invalid folder retirement review")
    try:
        if str(validate_managed_folder_path(p["path"], managed_root=p["managed_root"])) != p["path"]:
            raise ValueError("Noncanonical folder path")
    except ValidationError as exc:
        raise ValueError("Invalid folder retirement path") from exc


def retire(db: Session, action: PlannedAction, record: JobAction, roots: tuple[str, ...]) -> None:
    review = ActionReviewMetadata(resource_scope=record.resource_scope, resource_type=record.resource_type,
                                  resource_id=record.resource_id, managed_root=record.managed_root)
    validate_retirement(action, review, roots)
    folder = FolderRepository(db).lock(action.parameters["folder_id"])
    job = db.get(Job, record.job_id)
    root = db.info.get("root_path")
    if (not folder or not job or not root or root != record.managed_root or not folder.root_id
            or folder.root_id != db.info.get("root_id") or job.root_id != folder.root_id or job.dry_run
            or job.payload.get("operation") != "retire_folder" or job.payload.get("folder_id") != folder.id
            or job.payload.get("managed_root") != root or folder.enabled or folder.retirement_job_id != job.id
            or not record.approval_required or record.lifecycle_closed or action != retirement(folder, root)
            or any(dependencies(db, folder).values())):
        raise ValueError("Stale or unauthorized folder retirement")
    folder.retired = True
    if not db.info.get("protected_execution"):
        record.lifecycle_closed = True
