"""Reviewed deployment changes with a durable, root-only undo record."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import PurePosixPath

from sftp_access_manager.core.service_domains import ROLES
from sftp_access_manager.linux.executor import (
    CommandExecutor, atomic_write_text_file, protected_path, protected_text, withdraw_deployment_file,
)
from sftp_access_manager.linux.login import BASE, PAM
from sftp_access_manager.linux.sshd import checked
from sftp_access_manager.runtime.install_plan import ETC, Site
from sftp_access_manager.runtime import root_instances

SYSTEM = "/etc/systemd/system/sftp-manager-"
CONTEXT = BASE + "contexts/users/sftpm_u"
SOCKET = "reaper.socket"
TEMPLATE = "reaper@.service"


def dropin(role: str) -> str:
    if role not in ROLES:
        raise ValueError("Invalid service role")
    return SYSTEM + role + ".service.d/50-sftpm-domain.conf"


def allowed(phase: str) -> set[str]:
    if phase == "prepare":
        return {CONTEXT, PAM}
    if phase == "inventory":
        return {dropin(role) for role in ROLES}
    if phase == "activate":
        return {dropin(role) for role in ROLES} | {SYSTEM + SOCKET, SYSTEM + TEMPLATE,
            ETC + "/worker/profile.json", ETC + "/host/profile.json", ETC + "/scheduler/profile.json"}
    raise ValueError("Invalid deployment phase")


@dataclass(frozen=True)
class Change:
    path: str
    before: str | None
    after: str
    mode: int


def current(path: str, mode: int) -> str | None:
    try:
        info = protected_path(path, directory=False, missing=True)
    except FileNotFoundError:
        if path not in allowed("inventory"):
            raise
        return None
    if not info:
        return None
    if info.st_mode & 0o7777 != mode or info.st_gid:
        raise PermissionError("Unexpected deployment permissions for " + path)
    return protected_text(path)


def change(path: str, after: str, *, replace: bool = False) -> Change:
    mode = 0o600 if path.endswith(".json") else 0o644
    before = current(path, mode)
    if (before is not None) != replace:
        raise ValueError("Unexpected existing or missing file " + path)
    return Change(path, before, after, mode)


def receipt(phase: str) -> str:
    allowed(phase)
    return ETC + "/deployment-" + phase + ".json"


def snapshot(phase: str, changes: tuple[Change, ...], modules: dict[str, str], site: str) -> str:
    expected = allowed(phase)
    if phase == "activate" and any(c.path == SYSTEM + "qualification.path" for c in changes):
        expected.update({SYSTEM + "qualification.path", SYSTEM + "qualification.service"})
    if phase == "activate" and len(changes) > len(expected):
        for root in root_instances.secondary(Site.model_validate_json(site)):
            expected.update(root_instances.paths(root))
    if len(changes) != len(expected) or {c.path for c in changes} != expected:
        raise ValueError("Invalid deployment file set")
    return json.dumps({"phase": phase, "files": [asdict(c) for c in changes], "modules": modules,
                       "site": sha256(site.encode()).hexdigest()}, sort_keys=True)


def read(phase: str) -> tuple[str, tuple[Change, ...], dict[str, str]]:
    raw = current(receipt(phase), 0o600)
    if not raw:
        raise ValueError("No matching deployment receipt")
    data = json.loads(raw)
    changes = tuple(Change(**row) for row in data["files"])
    if snapshot(phase, changes, data["modules"], protected_text(ETC + "/site.json")) != raw:
        raise ValueError("Site or deployment receipt changed")
    return raw, changes, data["modules"]


def publish(executor: CommandExecutor, changes: tuple[Change, ...], *, undo: bool = False) -> None:
    for item in changes[::-1] if undo else changes:
        expected, desired = (item.after, item.before) if undo else (item.before, item.after)
        existing = current(item.path, item.mode)
        if undo and existing == desired:
            continue
        if existing != expected:
            raise ValueError("Deployment file changed " + item.path)
        if desired is None:
            withdraw_deployment_file(item.path, item.after)
        else:
            if current(item.path, item.mode) != expected:
                raise ValueError("File changed before publication")
            protected_path(str(PurePosixPath(item.path).parent), directory=True)
            atomic_write_text_file(item.path, desired, mode=item.mode)
            checked(executor, ("restorecon", item.path))
        if current(item.path, item.mode) != desired:
            raise ValueError("Deployment readback failed")
