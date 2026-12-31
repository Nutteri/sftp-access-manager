"""Durable, account-specific enforcement after a managed directory access reduction."""
from __future__ import annotations

from hashlib import sha256
import json
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.effective_access import PERMISSION_RANK, highest_permission
from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.database.models import Folder, Job, JobAction, PermissionGrant, Role, User
from sftp_access_manager.linux.executor import CommandExecutor

if TYPE_CHECKING:
    from sftp_access_manager.core.application_services import ReadOnlyManagementService
    from sftp_access_manager.core.host_layout import HostRoot

STOP = ActionKind.TERMINATE_SFTP_SESSIONS
CHECK = ActionKind.VERIFY_GRANT_ACCESS
STEPS = (STOP, CHECK)
NAMES = (STOP.value, CHECK.value)


def policy(db: Session, role: Role, folder: Folder) -> str:
    """Bind the full affected membership and alternative grant sources after the change."""
    grants = db.scalars(select(PermissionGrant).where(PermissionGrant.folder_id == folder.id))
    snapshot = [folder.id, folder.path, folder.enabled, folder.retired, folder.directory_identity,
                folder.directory_uncertain, role.id, role.linux_group, role.managed_gid,
                sorted((u.id, u.username, u.access_enabled, sorted(r.id for r in u.roles)) for u in role.users),
                sorted((g.id, g.role_id, g.permission.value, str(g.expiry_utc)) for g in grants if g.access_enabled)]
    return sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()


def reductions(role: Role, before: list[tuple[str, str]], after: list[tuple[str, str]]) -> list[User]:
    result = []
    for user in sorted(role.users, key=lambda u: u.id):
        ids = {r.id for r in user.roles}
        previous = [level for rid, level in before if rid in ids]
        current = [level for rid, level in after if rid in ids]
        old = highest_permission(previous) if previous else None
        new = highest_permission(current) if current else None
        if old and (not new or PERMISSION_RANK[old] > PERMISSION_RANK[new]):
            result.append(user)
    return result


def identities(service: ReadOnlyManagementService, users: list[User]) -> list[dict[str, object]]:
    if not users:
        return []
    from sftp_access_manager.core.application_services import ReadOnlyManagementError
    from sftp_access_manager.core.grant_lifecycle import GrantConflict
    try:
        records = service.get_inventory_users()
    except ReadOnlyManagementError as exc:
        raise GrantConflict("Verify account identities before withdrawal") from exc
    selected: list[dict[str, object]] = []
    for user in users:
        matches = [r for r in records if r.username == user.username]
        if len(matches) != 1 or sum(r.uid == matches[0].uid for r in records) != 1:
            raise GrantConflict("Verify affected account identities before withdrawal")
        record = matches[0]
        if not 1000 <= record.uid < 65534 or record.home != "/" or record.shell != "/sbin/nologin":
            raise GrantConflict("Expected a managed SFTP account")
        selected.append(dict(user_id=user.id, username=user.username, uid=record.uid, gid=record.gid))
    return selected


def steps(role: Role, folder: Folder, targets: list[dict[str, object]]) -> tuple[PlannedAction, ...]:
    common = dict(role_id=role.id, folder_id=folder.id, group=role.linux_group, path=folder.path,
                  resource_scope=folder.path, resource_type="folder", resource_id=folder.id)
    return tuple(PlannedAction(STOP, f"Disconnect all SFTP sessions for {t['username']}",
                               {**common, **t}, destructive=True, requires_approval=True) for t in targets) + (
        PlannedAction(CHECK, f"Verify remaining access to {folder.path}", common, requires_approval=True),)


def outstanding(db: Session, role: Role, folder: Folder) -> Job | None:
    return db.scalar(select(Job).where(
        Job.root_id == role.root_id, Job.payload["role_id"].as_string() == role.id,
        Job.payload["folder_id"].as_string() == folder.id,
        Job.payload["cutoff_policy"].as_string().is_not(None),
        Job.status.not_in(("succeeded", "retired", "cancelled", "rejected"))).order_by(Job.created_at.desc()).limit(1))


def replacement_targets(db: Session, service: ReadOnlyManagementService, prior: Job,
                        role: Role, folder: Folder) -> list[dict[str, object]]:
    """Never infer completed disconnections from the absence of an ACL."""
    from sftp_access_manager.core.grant_lifecycle import GrantConflict
    from sftp_access_manager.core.job_lifecycle import lock_review
    actions = lock_review(db, prior)
    if (prior.status != "failed" or prior.payload.get("workflow") not in {"grant_lifecycle", "finding_repair"}
            or prior.payload.get("path") != folder.path or prior.payload.get("group") != role.linux_group
            or any(a.apply_status == "applying" for a in actions)):
        raise GrantConflict("Review outstanding enforcement before requesting a replacement")
    targets = prior.payload["cutoff_targets"]
    selected = {t["user_id"] for t in targets}
    users = sorted((u for u in role.users if u.id in selected), key=lambda u: u.id)
    if not users or identities(service, users) != sorted(targets, key=lambda t: t["user_id"]):
        raise GrantConflict("Original target identity changed. Contain and investigate before retrying")
    return targets


def attach(db: Session, role: Role, folder: Folder, plan: ActionPlan,
           targets: list[dict[str, object]], payload: dict[str, object]) -> ActionPlan:
    if not targets:
        return plan
    payload.update(cutoff_policy=policy(db, role, folder), cutoff_targets=targets)
    return ActionPlan(actions=plan.actions + steps(role, folder, targets), dry_run=True)


def validate(db: Session, job: Job) -> tuple[Role, Folder]:
    data = job.payload
    if (job.root_id != db.info.get("root_id") or not job.root_id or job.dry_run
            or data.get("managed_root") != db.info.get("root_path")
            or data.get("workflow") not in {"grant_lifecycle", "finding_repair"}
            or data.get("operation") not in {"disable", "bulk_disable", "update", "expire", "reconcile"}):
        raise ValueError("Invalid cutoff origin")
    role = db.get(Role, data["role_id"])
    folder = db.get(Folder, data["folder_id"])
    if (not role or not folder or role.root_id != job.root_id or folder.root_id != job.root_id
            or data["path"] != folder.path or data["group"] != role.linux_group
            or data["cutoff_policy"] != policy(db, role, folder)):
        raise ValueError("Review changed withdrawal impact")
    targets = data["cutoff_targets"]
    members = {u.id: u.username for u in role.users}
    if (not isinstance(targets, list) or not targets or any(
            not isinstance(t, dict) or set(t) != {"user_id", "username", "uid", "gid"}
            or t["user_id"] not in members or members[t["user_id"]] != t["username"]
            or type(t["uid"]) is not int or type(t["gid"]) is not int
            or not 1000 <= t["uid"] < 65534 or not 0 < t["gid"] < 65534 for t in targets)
            or len({t["user_id"] for t in targets}) != len(targets)):
        raise ValueError("Invalid cutoff selection")
    return role, folder


def require_step(db: Session, job: Job, record: JobAction, action: PlannedAction) -> tuple[Role, Folder]:
    from sftp_access_manager.core.apply import serialize_planned_action
    role, folder = validate(db, job)
    ordered = list(db.scalars(select(JobAction).where(JobAction.job_id == job.id).order_by(JobAction.action_index)))
    tail = steps(role, folder, job.payload["cutoff_targets"])
    if (record.job_id != job.id or record not in ordered[-len(tail):] or not record.approval_required
            or record.resource_scope != folder.path or record.resource_id != folder.id
            or record.managed_root != db.info["root_path"] or serialize_planned_action(action) != record.action
            or [a.action for a in ordered[-len(tail):]] != [serialize_planned_action(step) for step in tail]
            or any(a.apply_status != "applied" for a in ordered[:ordered.index(record)])):
        raise ValueError("Incomplete or changed revocation sequence")
    return role, folder


def execute(db: Session, job: Job, record: JobAction, action: PlannedAction, executor: CommandExecutor,
            host: HostRoot | None, actor: str) -> None:
    from sftp_access_manager.core.filesystem_access import FilesystemVerification
    from sftp_access_manager.linux.executor import disconnect_sftp_sessions
    from sftp_access_manager.linux.host_accounts import account
    role, folder = require_step(db, job, record, action)
    if action.kind == STOP:
        p = action.parameters
        if not host or host.path != db.info["root_path"]:
            raise ValueError("Confined account helper required")
        local = account(executor, host, p["username"])
        if not local or (local.uid, local.gid) != (p["uid"], p["gid"]):
            raise ValueError("Reviewed account identity changed")
        disconnect_sftp_sessions(host, local.username, local.uid)
    else:
        from sftp_access_manager.core.directory_review import confined_execution, observation
        if confined_execution():
            from sftp_access_manager.core.application_services import ReadOnlyManagementService
            from sftp_access_manager.linux.inventory import LinuxInventoryService
            root = db.info["root_path"]
            directory = LinuxInventoryService(executor, managed_host=True).managed_directory(
                folder.path, managed_roots=(root,))
            remaining = ReadOnlyManagementService.project_grant(
                role, folder, directory.acl_entries, job.payload["effective_permission"]).actions
            if (directory.acl_error or not directory.acl_entries or observation(root, folder) != "verified"
                    or any(job.payload["workflow"] != "finding_repair" or step.kind in
                           (ActionKind.SET_ACL, ActionKind.REMOVE_ACL) for step in remaining)):
                raise ValueError("Directory or ACL verification failed")
        verifier = FilesystemVerification(db, executor, (db.info["root_path"],))
        reports = [verifier.verify(user, folder, actor=actor, job_id=job.id) for user in role.users]
        if not reports or any(report.status != "compliant" for report in reports):
            raise ValueError("Remaining filesystem access is unverified or differs from policy")


def drift_targets(db: Session, service: ReadOnlyManagementService, role: Role, folder: Folder,
                  plan: ActionPlan) -> list[dict[str, object]]:
    """Compare the excess access ACL with the remaining policy, never default ACLs alone."""
    if not role.users or not any(a.kind in {ActionKind.REMOVE_ACL, ActionKind.SET_ACL} for a in plan.actions):
        return []
    entries = service.grant_inventory(folder)
    old = next((e.permissions for e in entries if not e.default and e.entry_type == "group"
                and e.qualifier == role.linux_group), None)
    if not old:
        return []
    remaining = [(g.role_id, g.permission.value) for g in folder.permission_grants if g.access_enabled]
    before = remaining + [(role.id, "write" if "w" in old else "read")]
    return identities(service, reductions(role, before, remaining))


def recheck(db: Session, job: Job, record: JobAction, action: PlannedAction, executor: CommandExecutor) -> None:
    if action.kind in STEPS:
        require_step(db, job, record, action)
    elif job.payload.get("cutoff_policy"):
        validate(db, job)
    elif job.payload.get("cutoff_snapshot"):
        role = db.get(Role, job.payload["role_id"])
        folder = db.get(Folder, job.payload["folder_id"])
        if not role or not folder or policy(db, role, folder) != job.payload["cutoff_snapshot"]:
            raise ValueError("Withdrawal scope changed")
    elif action.kind == ActionKind.REMOVE_ACL:
        role = db.get(Role, action.parameters.get("role_id"))
        if role and role.users:
            raise ValueError("Replan folder withdrawal with session impact")
    elif action.kind == ActionKind.SET_ACL and action.parameters.get("permissions") == "r-x":
        from sftp_access_manager.linux.executor import confined_execution
        if confined_execution():
            from sftp_access_manager.linux.inventory import LinuxInventoryService
            params = action.parameters
            directory = LinuxInventoryService(executor, managed_host=True).managed_directory(
                params["path"], managed_roots=(db.info["root_path"],))
            if directory.acl_error or not directory.acl_entries or any(
                    e.entry_type == "group" and not e.default and e.qualifier == params.get("target")
                    and "w" in e.permissions for e in directory.acl_entries):
                raise ValueError("Review possible downgrade through Grants")


def check_impact(db: Session, job: Job, requester: str | None) -> None:
    from sftp_access_manager.identity.ownership import OwnershipDenied
    from sftp_access_manager.identity.reconciliation import require_accounts
    from sftp_access_manager.database.models import Principal
    role, folder = validate(db, job)
    if requester is None:
        if job.payload.get("operation") != "expire":
            raise ValueError("Missing submitter")
        return
    principal = db.get(Principal, requester)
    if not principal:
        raise ValueError("Unknown submitter")
    try:
        require_accounts(db, principal, [u.id for u in role.users])
    except OwnershipDenied as exc:
        raise ValueError("Ownership changed") from exc
