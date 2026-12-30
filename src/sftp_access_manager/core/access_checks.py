"""Identify the user-folder pairs affected by a reconciliation run."""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy.orm import Session

from sftp_access_manager.core.filesystem_access import FilesystemVerification
from sftp_access_manager.database.models import Folder, Job, JobAction, User
from sftp_access_manager.database.repositories import FolderRepository, RoleRepository, UserRepository
from sftp_access_manager.linux.executor import CommandExecutor


def verify_reconciled_access(
    session: Session, executor: CommandExecutor, roots: tuple[str, ...], job: Job,
    actions: Sequence[JobAction], actor: str,
) -> None:
    targets: dict[tuple[str, str], tuple[User, Folder]] = {}
    folders, users, roles = FolderRepository(session), UserRepository(session), RoleRepository(session)

    def include(user: User, folder: Folder) -> None:
        targets[user.id, folder.id] = (user, folder)

    def include_user(user: User) -> None:
        if user.sftp_root_folder:
            include(user, user.sftp_root_folder)
        for role in user.roles:
            for grant in role.permission_grants:
                if grant.access_enabled:
                    include(user, grant.folder)

    workflow = job.payload.get("workflow")
    if workflow == "grant_lifecycle":
        folder = folders.get(str(job.payload["folder_id"]))
        role = roles.get(str(job.payload["role_id"]))
        if folder and role and folder.path == job.payload["path"]:
            for member in role.users:
                include(member, folder)
    elif workflow in {"user_reconcile", "bulk_user_reconcile", "access_request"}:
        for user_id in job.payload.get("user_ids", [job.payload.get("user_id")]):
            user = users.get(str(user_id))
            if user:
                include_user(user)

    for action in actions:
        params = action.action.get("parameters", {})
        group = params.get("group_name") or params.get("group") or params.get("target")
        if not isinstance(group, str):
            continue
        role = roles.get_by_group(group)
        if role is None:
            continue
        if action.action_kind in {"set_acl", "set_default_acl", "remove_acl", "remove_default_acl"}:
            folder = folders.get_by_path(str(params.get("path")))
            if folder:
                for member in role.users:
                    include(member, folder)
        elif action.action_kind in {"add_group_membership", "add_user_to_group", "remove_user_from_group"}:
            user = users.get_by_username(str(params.get("username")))
            if user:
                for grant in role.permission_grants:
                    include(user, grant.folder)
                for path in params.get("review_scopes", []):
                    folder = folders.get_by_path(path)
                    if folder:
                        include(user, folder)

    if targets:
        verifier = FilesystemVerification(session, executor, roots)
        for member, directory in targets.values():
            verifier.verify(member, directory, actor=actor, job_id=job.id)
