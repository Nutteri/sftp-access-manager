"""Service for one fixed set of local systemd manager operations. No database access."""
import logging

from sftp_access_manager.core.host_layout import HostRoot, host_roots
from sftp_access_manager.core.validators import validate_linux_username
from sftp_access_manager.linux.executor import (
    manager_scope, CommandExecutor, CommandFailedError, RealCommandExecutor, answer_manager,
    manager_masked, manager_request, manager_stamp, protected_text,
)
from sftp_access_manager.linux.host_accounts import account
from sftp_access_manager.linux.uid_reservations import reserve, retired
from sftp_access_manager.linux.inventory import parse_passwd
from sftp_access_manager.linux.login import local_targets
from sftp_access_manager.linux.sshd import checked
from sftp_access_manager.runtime import user_managers as managers
from sftp_access_manager.runtime.install_plan import ETC, Site


def absent(executor: CommandExecutor, uid: int, name: str) -> None:
    if any(u.uid == uid or u.username == name for u in parse_passwd(protected_text("/etc/passwd"))):
        raise ValueError("Local account or UID still present")
    for lookup in (str(uid), name):
        try:
            checked(executor, ("getent", "passwd", lookup))
        except CommandFailedError as exc:
            if exc.result.returncode == 2:
                continue
            raise
        raise ValueError("Reassigned account or UID")


def reconcile(executor: CommandExecutor, root: HostRoot, operation: str, name: str, uid: int) -> None:
    validate_linux_username(name)
    if type(uid) is not int or not 1000 <= uid < 65534 or operation not in {"create", "verify", "release"}:
        raise ValueError("Invalid manager operation")
    key = str(uid)
    records = managers.receipts()
    previous = records.get(key)
    if previous is not None:
        if operation == "create" or previous.split(":")[0] != name:
            raise ValueError("Review possible UID reuse")
        if ":" in previous and previous != f"{name}:{root.group}:{manager_stamp(uid)}":
            raise ValueError("Root or mask identity changed")
        if not manager_masked(uid):
            raise ValueError("Missing owned mask")
    if any(v.split(":")[0] == name and k != key for k, v in records.items()):
        raise ValueError("Review username reuse")
    unit = f"user@{uid}.service"
    if operation == "release":
        absent(executor, uid, name)
        reserve(uid)
        if previous is None:
            return
        managers.check_inactive(executor, uid, name, True, False)
        absent(executor, uid, name)
        checked(executor, ("systemctl", "unmask", unit))
        if manager_masked(uid):
            raise RuntimeError("Manager mask remains")
        del records[key]
    else:
        if uid in retired():
            raise ValueError("Reserved numeric file owner")
        user = account(executor, root, name)
        if not user or user.uid != uid or name not in local_targets(root)[1]:
            raise ValueError("Unexpected local account")
        if managers.verify_manager(executor, uid, name, missing_ok=previous is None):
            return  # An existing operator mask is never adopted.
        if operation != "create" and previous is None:
            raise ValueError("Review missing mask on existing account")
        checked(executor, ("systemctl", "mask", unit))
        managers.verify_manager(executor, uid, name)
        records[key] = f"{name}:{root.group}:{manager_stamp(uid)}"
    managers.save(records)


def main() -> None:
    site = Site.model_validate_json(protected_text(ETC + "/site.json"))
    executor = RealCommandExecutor(enable_real_execution=True, host_environment=True,
                                   allowed_commands=frozenset({"getent", "systemctl"}), timeout_seconds=5)
    groups, operations = manager_scope()
    for root in host_roots(list(site.roots)):
        if root.group not in groups:
            continue
        request = manager_request(root)
        if request is None:
            continue
        token, operation, name, uid = request
        try:
            if operation not in operations:
                raise PermissionError("Operation not commissioned")
            if operation == "reserve_gid":
                from sftp_access_manager.linux.gid_reservations import reserve as reserve_group
                reserve_group(executor, root, name, uid)
            else:
                reconcile(executor, root, operation, name, uid)
        except Exception:
            logging.exception("Blocked manager operation %s for UID %d", operation, uid)
            answer_manager(root, token, False)
        else:
            answer_manager(root, token, True)


if __name__ == "__main__":
    main()
