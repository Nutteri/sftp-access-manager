"""One transaction for desired state, request correlation and the ordered worker job."""
from datetime import UTC
from typing import Any, cast

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.access_preview import preview
from sftp_access_manager.core.access_requests import Requests, RequestUnavailable
from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.grant_batch import schedule_grants
from sftp_access_manager.core.models import ActionKind
from sftp_access_manager.core.onboarding import Defaults, Intent
from sftp_access_manager.core.onboarding_guard import access_snapshot
from sftp_access_manager.core.onboarding_plan import OnboardingPlan
from sftp_access_manager.core.request_approval import fingerprint
from sftp_access_manager.core.validators import validate_linux_group_name, validate_linux_username, validate_role_name
from sftp_access_manager.database.models import AccessRequest, Entitlement, Folder, Job, PermissionGrant, Role, User
from sftp_access_manager.database.repositories import (
    FolderRepository, JobActionRepository, JobRepository, PermissionGrantRepository, RoleRepository, UserRepository,
)
from sftp_access_manager.identity import entitlements, lifecycle
from sftp_access_manager.worker.reconcile_job import persist_workflow_reconcile_job


def lock_dependencies(db: Session, intent: Intent, rows: list[dict[str, Any]], defaults: Defaults) -> None:
    roles = {row["role_id"] for row in rows if row.get("role_id")}
    if intent.target_id:
        target = db.scalar(select(User).where(User.id == intent.target_id).with_for_update())
        if not target:
            raise ValueError("Target unavailable")
        outstanding = db.scalar(select(Entitlement.id).join(Job, Entitlement.provisioning_job_id == Job.id)
                                .where(Entitlement.target_id == target.id, Entitlement.deleted_at.is_(None),
                                       Entitlement.disabled_at.is_(None), Job.status != "succeeded").limit(1))
        if outstanding:
            raise ValueError("Resolve the existing provisioning job before assigning this account")
        roles.update(r.id for r in target.roles)
    if defaults.group:
        owner = RoleRepository(db).get_by_group(defaults.group)
        if owner:
            roles.add(owner.id)
    for identifier in sorted(roles):
        role = RoleRepository(db).lock(identifier)
        if not role or not role.enabled or role.delete_job_id:
            raise ValueError("Review active roles and folder groups")
    for identifier in sorted({g.folder_id for g in intent.access if g.folder_id}):
        if not FolderRepository(db).lock(identifier):
            raise ValueError("Folder unavailable")
    list(db.scalars(select(PermissionGrant).where(PermissionGrant.role_id.in_(roles))
                    .order_by(PermissionGrant.id).with_for_update()))
    db.expire_all()


def resolve_folder(db: Session, row: dict[str, Any], defaults: Defaults) -> Folder:
    folders = FolderRepository(db)
    root = db.info["root_path"]
    path = root + row["path"]
    if not folders.ancestors_enabled(path):
        raise ValueError("A parent folder is disabled or retired")
    if row["folder_id"]:
        folder = folders.get(row["folder_id"])
        if not folder or folder.path != path or not folder.enabled or folder.retirement_job_id:
            raise ValueError("Folder unavailable")
        return folder
    if not defaults.owner or not defaults.group:
        raise ValueError("Configure folder ownership")
    return folders.create(path=path, owner=defaults.owner, group=defaults.group,
                          mode=int(defaults.mode, 8), managed_root=root)


def submit(service: Requests, inventory: ReadOnlyManagementService, identifier: str,
           version: int, digest: str, password: str | None) -> AccessRequest:
    db, actor = service.db, service.actor
    item = service.repo.get(identifier, lock=True)
    if not item:
        raise RequestUnavailable()
    if item.status == "submitted" and item.submitted_digest == digest and item.version == version + 1:
        return item
    if item.status != "draft" or item.version != version:
        raise ValueError("Draft closed or changed. Reopen the request.")
    intent = Intent.model_validate(item.intent)
    if bool(intent.new_person) != (password is not None):
        raise ValueError("A temporary password is required only for a new end user")
    service.repo.defaults(lock=True)
    defaults, revision = service.policy()
    proposed = preview(db, service.repo, intent, defaults, revision, version)
    if proposed["digest"] != digest or proposed["blockers"]:
        raise ValueError("Resolve blockers and review the current request again")
    rows = cast(list[dict[str, Any]], proposed["access"])
    lock_dependencies(db, intent, rows, defaults)
    defaults, revision = service.policy()
    if preview(db, service.repo, intent, defaults, revision, version)["digest"] != digest:
        raise ValueError("Dependencies changed. Review access again.")
    root = db.info["root_path"]
    if any(entry.new_path for entry in intent.access):
        inventory.require_provisioning_parent(root + defaults.parent)
    plan = OnboardingPlan(root, inventory)
    users = UserRepository(db)
    username = validate_linux_username(str(proposed["target"]))
    if JobActionRepository(db).lifecycle_action(username, ActionKind.DISABLE_USER.value):
        raise ValueError("Account retirement has started")
    target = users.get(intent.target_id) if intent.target_id else users.create(username=username)
    if target is None or not target.access_enabled:
        raise ValueError("Account unavailable")
    plan.target(target, not intent.target_id)
    checked: set[str] = set()
    for role in target.roles:
        for grant in role.permission_grants:
            if grant.access_enabled:
                plan.grant(grant, target, False, inherited=True)
                if grant.folder_id not in checked:
                    assessment = inventory.verify_filesystem(db, target, grant.folder, actor.username)
                    if assessment.status != "compliant":
                        raise ValueError("Reconcile inherited filesystem access before assigning this account")
                    checked.add(grant.folder_id)
    if intent.new_person and password is not None:
        person = lifecycle.create_end_user(db, actor, intent.new_person, password, str(proposed["enrollment_policy"]),
                                           str(proposed["provisioning_policy"]))
    else:
        person, = lifecycle.end_users(db, intent.person_id)
    resources: list[dict[str, str]] = []
    for row, spec in zip(rows, intent.access, strict=True):
        folder = resolve_folder(db, row, defaults)
        plan.folder(folder, not spec.folder_id)
        if row["operation"] == "inherited":
            resources.append({"folder_id": folder.id, "operation": "inherited"})
            continue
        new = row["operation"] == "create_role_and_grant"
        if new:
            role = RoleRepository(db).create(name=validate_role_name(row["role"]),
                                             linux_group=validate_linux_group_name(row["linux_group"]))
            grant = PermissionGrantRepository(db).create(role=role, folder=folder, permission=spec.permission)
            if spec.expires_at:
                schedule_grants(db, [grant], spec.expires_at.astimezone(UTC), actor.username,
                                (intent.justification or "").strip(), item.id)
        else:
            existing = RoleRepository(db).get(row["role_id"])
            if not existing:
                raise ValueError("Role unavailable")
            role = existing
            grant, = role.permission_grants
        plan.grant(grant, target, new)
        users.add_role(target, role)
        resources.append({"folder_id": folder.id, "role_id": role.id, "grant_id": grant.id,
                          "operation": row["operation"]})
    job, actions = persist_workflow_reconcile_job(
        db, managed_root=root, actor=actor.username, plan=plan.ordered(),
        payload={"workflow": "access_request", "access_request_id": item.id, "version": version,
                 "digest": digest, "user_id": target.id, "username": target.username,
                 "person_id": person.id, "resources": resources},
    )
    if not actions:
        JobRepository(db).mark_succeeded(job, result={"action_count": 0}, logs=["No host changes required"])
    deadline = intent.entitlement_expires_at
    expiry = deadline.astimezone(UTC).replace(tzinfo=None) if deadline else None
    entitlement = entitlements.create(db, actor, person, target.id, expiry)
    entitlement.provisioning_job_id = job.id
    job.payload = {**job.payload, "access_snapshot": access_snapshot(db, target)}
    item.provisioning_job_id = job.id
    item.submitted_digest = digest
    item.version += 1
    item.status = "submitted"
    review = {**proposed, "justification": intent.justification,
              "entitlement_expires_at": deadline.isoformat() if deadline else None}
    approval_digest = fingerprint(item, job, actions, review)
    job.payload = {**job.payload, "approval_digest": approval_digest}
    service.record("submitted", item.id, item.version, job_id=job.id, entitlement_id=entitlement.id,
                   review=review, approval_digest=approval_digest,
                   digest=digest, action_count=len(actions), resources=resources, user_id=target.id, person_id=person.id)
    db.flush()
    return item
