"""Qualify the systemd user-manager boundary for dedicated local SFTP UIDs."""
from hashlib import sha256
import json

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux.executor import (
    CommandExecutor, CommandFailedError, atomic_write_text_file, manager_masked, manager_stamp, protected_path, protected_text,
)
from sftp_access_manager.linux.inventory import parse_passwd
from sftp_access_manager.linux.login import local_targets
from sftp_access_manager.linux.sshd import checked
from sftp_access_manager.runtime.install_plan import ETC
from sftp_access_manager.runtime.session_topology import properties

RECORD = ETC + "/manager-masks.json"


def targets(roots: tuple[HostRoot, ...]) -> dict[int, str]:
    names = {name for root in roots for name in local_targets(root)[1]}
    users = {u.uid: u.username for u in parse_passwd(protected_text("/etc/passwd")) if u.username in names}
    if set(users.values()) != names:
        raise ValueError("Unstable local identities")
    return users


def verify_manager(executor: CommandExecutor, uid: int, name: str, *, missing_ok: bool = False) -> bool:
    masked = manager_masked(uid)
    entry = checked(executor, ("getent", "passwd", str(uid)))
    user, = parse_passwd(entry)
    if user.username != name or user.uid != uid or user.home != "/" or user.shell != "/sbin/nologin":
        raise ValueError("Unexpected local account")
    return check_inactive(executor, uid, name, masked, missing_ok)


def check_inactive(executor: CommandExecutor, uid: int, name: str, masked: bool, missing_ok: bool) -> bool:
    unit = f"user@{uid}.service"
    state = properties(checked(executor, ("systemctl", "show", unit, "-p",
                                          "LoadState,ActiveState,MainPID,UnitFileState")))
    if (state["ActiveState"] != "inactive" or state["MainPID"] != "0"
            or protected_path("/var/lib/systemd/linger/" + name, directory=False, missing=True)):
        raise ValueError("Running, failed or lingering user manager for " + name)
    if (masked and state["LoadState"] == "masked" and state["UnitFileState"] == "masked"):
        return True
    if missing_ok and not masked and state["LoadState"] == "loaded" and state["UnitFileState"] == "static":
        return False
    raise ValueError("Persistent instance mask required for " + name)


def receipts() -> dict[str, str]:
    info = protected_path(RECORD, directory=False, missing=True)
    if info is None:
        return {}
    values = json.loads(protected_text(RECORD))
    if (info.st_gid or info.st_mode & 0o7777 != 0o600 or not isinstance(values, dict)
            or not all(k.isdecimal() and k == str(int(k)) and 1000 <= int(k) < 65534
                       and isinstance(v, str) for k, v in values.items())):
        raise ValueError("Invalid user-manager receipt")
    for key, value in values.items():
        name, *identity = value.split(":")
        if not name or (identity and (len(identity) != 3 or ":".join(identity[1:]) != manager_stamp(int(key)))):
            raise ValueError("Invalid or changed mask identity")
    return values


def save(records: dict[str, str]) -> None:
    atomic_write_text_file(RECORD, json.dumps(records, sort_keys=True) + "\n", mode=0o600)
    if receipts() != records:
        raise RuntimeError("Manager receipt verification failed")


def review(executor: CommandExecutor, roots: tuple[HostRoot, ...]) -> tuple[str, list[tuple[str, int, str]]]:
    users = targets(roots)
    previous = receipts()
    actions: list[tuple[str, int, str]] = []
    for uid, name in sorted(users.items()):
        if previous.get(str(uid), name).split(":")[0] != name:
            raise ValueError("Review UID reuse before activation")
        if not verify_manager(executor, uid, name, missing_ok=True):
            if str(uid) in previous:
                raise ValueError("Owned user manager mask missing")
            actions.append(("mask", uid, name))
    for key, name in sorted(previous.items()):
        name = name.split(':')[0]
        uid = int(key)
        if uid not in users:
            if not manager_masked(uid):
                raise ValueError("Owned user manager mask changed")
            try:
                checked(executor, ("getent", "passwd", key))
            except CommandFailedError as exc:
                if exc.result.returncode != 2:
                    raise
            else:
                raise ValueError("Cannot unmask a reassigned UID")
            actions.append(("unmask", uid, name))
    evidence = ([root.path for root in roots], users, previous, actions)
    return sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest(), actions


def apply(executor: CommandExecutor, roots: tuple[HostRoot, ...], digest: str) -> None:
    expected, actions = review(executor, roots)
    if digest != expected:
        raise ValueError("Stale manager qualification plan")
    previous = receipts()
    for verb, uid, name in actions:
        checked(executor, ("systemctl", verb, f"user@{uid}.service"))
        if verb == "mask":
            verify_manager(executor, uid, name)
            previous[str(uid)] = name
        else:
            if manager_masked(uid):
                raise RuntimeError("Manager mask withdrawal failed")
            del previous[str(uid)]
        save(previous)


def require_qualified(executor: CommandExecutor, roots: tuple[HostRoot, ...]) -> None:
    if review(executor, roots)[1]:
        raise ValueError("Review the per-UID manager plan before activation")
