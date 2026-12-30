"""Approval and desired-state checks for single-entry ACL removals."""

from sqlalchemy.orm import Session

from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.core.validators import validate_linux_group_name
from sftp_access_manager.database.models import Folder, JobAction, Role
from sftp_access_manager.database.repositories import PermissionGrantRepository
from sftp_access_manager.errors.validation import ValidationError
from sftp_access_manager.linux.acl import AclRemovalResult, remove_group_acl, remove_group_default_acl
from sftp_access_manager.linux.executor import CommandExecutor
from sftp_access_manager.rbac.action_scope import ActionReviewMetadata, review_metadata_for_action

REMOVALS = frozenset({ActionKind.REMOVE_ACL, ActionKind.REMOVE_DEFAULT_ACL})


def validate_removal(action: PlannedAction, review: ActionReviewMetadata) -> None:
    params = action.parameters
    keys = {"path", "group", "expected_permissions", "role_id", "folder_id"}
    if set(params) != keys or not all(isinstance(v, str) and v for v in params.values()):
        raise ValueError("Invalid single-entry ACL removal parameters")
    if not action.destructive or not action.requires_approval:
        raise ValueError("ACL removal requires destructive action approval")
    if not review.managed_root or review.resource_scope != params["path"] or review.managed_root == params["path"]:
        raise ValueError("ACL removal must target a normalized path below a managed root")
    try:
        validate_linux_group_name(params["group"])
    except ValidationError as exc:
        raise ValueError("Invalid ACL group") from exc
    perms = params["expected_permissions"]
    if len(perms) != 3 or any(c not in (bit, "-") for c, bit in zip(perms, "rwx", strict=True)):
        raise ValueError("Invalid reviewed ACL permissions")


def removal_refusal(
    action: PlannedAction, record: JobAction, session: Session, roots: tuple[str, ...],
) -> str | None:
    try:
        review = review_metadata_for_action(action, managed_roots=roots)
        validate_removal(action, review)
    except ValueError as exc:
        return str(exc)
    if (record.resource_scope != review.resource_scope or record.resource_type != review.resource_type
            or record.managed_root != review.managed_root or not record.approval_required):
        return "ACL removal scope or approval requirements changed"
    params = action.parameters
    # Hold the parent locks through execution so concurrent FK inserts cannot restore a grant mid-apply.
    role = session.get(Role, params["role_id"], with_for_update=True, populate_existing=True)
    folder = session.get(Folder, params["folder_id"], with_for_update=True, populate_existing=True)
    if not role or not folder or not folder.enabled or folder.retired or role.linux_group != params["group"] or folder.path != params["path"]:
        return "Reviewed ACL target is no longer managed under the same identity"
    if any(g.role_id == role.id for g in PermissionGrantRepository(session).list_for_folder(folder.id)):
        return "A current permission grant requires this ACL"
    return None


def apply_removal(
    action: PlannedAction, executor: CommandExecutor, roots: tuple[str, ...],
    actor: str, audit: AuditLogger, action_hash: str,
) -> AclRemovalResult:
    params = action.parameters
    default = action.kind is ActionKind.REMOVE_DEFAULT_ACL
    primitive = remove_group_default_acl if default else remove_group_acl

    def log(outcome: str) -> None:
        audit.log(
            actor=actor, action="acl_removal", target_type="default_acl" if default else "acl",
            target_id=params["folder_id"], result=outcome,
            metadata={**params, "action_hash": action_hash, "kind": action.kind.value},
        )

    log("started")
    try:
        result = primitive(
            params["path"], params["group"], expected_permissions=params["expected_permissions"],
            executor=executor, managed_roots=roots,
        )
        if result.dry_run:
            raise RuntimeError("ACL removal was not executed")
    except Exception:
        log("failed")
        raise
    log("already_absent" if result.already_absent else "verified")
    return result
