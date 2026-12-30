"""Host-wide protection for group IDs referenced by retained ACLs."""
import json

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.validators import validate_linux_group_name
from sftp_access_manager.linux.executor import (
    CommandExecutor, CommandFailedError, atomic_write_text_file, protected_path, protected_text,
)
from sftp_access_manager.linux.sshd import checked

PATH = "/etc/sftp-manager/retired-gids.json"


def reservations() -> dict[int, str]:
    info = protected_path(PATH, directory=False, missing=True)
    if not info:
        return {}
    rows = json.loads(protected_text(PATH))
    if info.st_gid or info.st_mode & 0o7777 != 0o600 or not isinstance(rows, list):
        raise ValueError("Invalid group reservation file")
    result: dict[int, str] = {}
    for gid, owner in rows:
        if (type(gid) is not int or not 1000 <= gid < 65534 or gid in result
                or not isinstance(owner, str) or not owner.startswith("sftpm-")
                or not validate_linux_group_name(owner.partition(":")[2]).startswith("sftp_")):
            raise ValueError("Invalid group reservation")
        result[gid] = owner
    return result


def reserve(executor: CommandExecutor, root: HostRoot, group: str, gid: int) -> None:
    from sftp_access_manager.linux.group_retirement import lookup
    records = reservations()
    owner = root.group + ":" + group
    if (type(gid) is not int or lookup(executor, group) != gid
            or records.get(gid, owner) != owner):
        raise ValueError("Group identity mismatch")
    records[gid] = owner
    atomic_write_text_file(PATH, json.dumps(sorted(records.items())) + "\n", mode=0o600)
    if reservations() != records:
        raise RuntimeError("Group reservation not confirmed")


def available(executor: CommandExecutor, gid: int) -> bool:
    try:
        checked(executor, ("getent", "group", str(gid)))
    except CommandFailedError as exc:
        if exc.result.returncode == 2 and not exc.result.stdout and not exc.result.dry_run:
            return True
        raise
    return False


def allocate(executor: CommandExecutor, recorded: set[int]) -> int:
    limits: dict[str, int] = {}
    for line in protected_text("/etc/login.defs").splitlines():
        fields = line.partition("#")[0].split()
        if fields and fields[0] in {"GID_MIN", "GID_MAX"}:
            limits[fields[0]] = int(fields[1])
    low, high = limits["GID_MIN"], limits["GID_MAX"]
    if not 1000 <= low <= high < 65534:
        raise ValueError("Unsafe group allocation range")
    excluded = recorded | reservations().keys()
    local: set[int] = set()
    for command, size, index in ((("getent", "-s", "files", "group"), 4, 2),
                                 (("getent", "passwd"), 7, 3)):
        rows = checked(executor, command).splitlines()
        if not rows or any(len(row.split(":")) != size for row in rows):
            raise ValueError("Incomplete identity inventory")
        local.update(int(row.split(":")[index]) for row in rows)
    last = max((gid for gid in local if low <= gid <= high), default=low - 1)
    for gid in range(last + 1, high + 1):
        if gid not in excluded and available(executor, gid):
            return gid
    raise ValueError("Review exhausted group ID range")
