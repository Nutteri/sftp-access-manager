"""Bind approvals to durable folder identities, never implicitly adopt observed replacements."""
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.database.models import Folder, Job, JobAction
from sftp_access_manager.linux.executor import (
    CommandExecutor, RealCommandExecutor, confined_execution, directory_walk, reviewed_directory,
)
from sftp_access_manager.linux.runtime_labels import verify_data

CREATE = {ActionKind.CREATE_DIRECTORY, ActionKind.CREATE_FOLDER, ActionKind.ENSURE_DIRECTORY}
BOUND = CREATE | {ActionKind.SET_ACL, ActionKind.SET_DEFAULT_ACL, ActionKind.REMOVE_ACL,
                  ActionKind.REMOVE_DEFAULT_ACL}


def observation(root: str, folder: Folder) -> str:
    try:
        with directory_walk(root, folder.path) as pin:
            if pin.missing:
                return "missing"
            if folder.directory_uncertain:
                return "write outcome uncertain"
            if not folder.directory_identity:
                return "review required"
            return "verified" if pin.digest == folder.directory_identity else "replacement"
    except (OSError, ValueError):
        return "protection unavailable"


def binding(folder: Folder) -> str:
    return ("uncertain-" if folder.directory_uncertain else "") + (folder.directory_identity or "-")


def prepare(db: Session, root: str, action: PlannedAction, *, after_create: bool = False) -> PlannedAction:
    if action.kind not in BOUND or not confined_execution():
        return action
    path = action.parameters["path"]
    folder = db.scalar(select(Folder).where(Folder.path == path))
    if folder is None:
        raise ValueError("Directory must be registered before review")
    prior = binding(folder)
    try:
        with directory_walk(root, path) as pin:
            if action.kind in CREATE:
                purpose = "create" if pin.missing else "confirm"
            elif pin.missing and after_create:
                purpose = "dependent"
            elif not pin.missing and prior == pin.digest:
                purpose = "use"
            else:
                purpose = "blocked"
            token = f"{purpose}:{folder.id}:{prior}:{pin.digest}:{pin.missing}"
    except (OSError, ValueError):
        # Keep desired revocations and evidence even if the host becomes inaccessible.
        token = "blocked"
    if action.directory_review is not None and action.directory_review != token:
        raise ValueError("Folder evidence changed. Request a fresh review")
    return replace(action, directory_review=token)


@contextmanager
def execution(db: Session, record: JobAction, action: PlannedAction, executor: CommandExecutor,
              automatic: bool) -> Iterator[None]:
    if action.kind not in BOUND or not isinstance(executor, RealCommandExecutor):
        yield
        return
    root, path = record.managed_root, action.parameters["path"]
    token = action.directory_review
    if not root or not token or token.startswith("blocked") or root != db.info.get("root_path"):
        raise ValueError("Missing or unsafe folder identity. Request a new review")
    purpose, identifier, prior, digest, count = token.split(":")
    folder = db.scalar(select(Folder).where(Folder.id == identifier, Folder.path == path,
        Folder.root_id == db.info["root_id"]).with_for_update().execution_options(populate_existing=True))
    if not folder or not folder.enabled or folder.retired:
        raise ValueError("Folder unavailable")
    creating = action.kind in CREATE
    if purpose == "dependent":
        if (creating or automatic or folder.directory_creator != record.job_id
                or folder.directory_uncertain or not folder.directory_identity):
            raise ValueError("Missing approved creation result")
        digest, count = folder.directory_identity, "0"
    elif prior != binding(folder):
        raise ValueError("Folder binding changed. Review again")
    elif creating:
        if purpose == "confirm":
            job = db.get(Job, record.job_id)
            if not job or job.payload.get("workflow") != "finding_repair":
                raise ValueError("Confirm replacements through independent finding review")
        if automatic or not record.approved or purpose != ("create" if int(count) else "confirm"):
            raise ValueError("Explicit folder review required")
    elif purpose != "use" or digest != prior or int(count):
        raise ValueError("Folder replacement requires independent review")
    host = getattr(executor, "host", None)
    if not host:
        raise ValueError("Missing protected host")
    if creating and action.parameters.get("mode", 0o700) not in (0o700, 0o750):
        raise ValueError("Unsupported protected directory mode")
    labels = getattr(executor, "labels")
    verify_data(labels, host, path, creating=creating)
    executor.directory_write_started = False
    try:
        with reviewed_directory(executor, root, path, digest, int(count), action.parameters.get("mode", 0o700)) as pin:
            yield
            verify_data(labels, host, path, creating=False)
    except Exception as exc:
        if executor.directory_write_started:
            folder.directory_uncertain = True
            raise ValueError("Directory write outcome uncertain. Inspect and independently verify before retry") from exc
        raise
    if creating:
        folder.directory_uncertain = False
        folder.directory_identity = pin.digest
        folder.directory_creator = record.job_id if purpose == "create" else None
