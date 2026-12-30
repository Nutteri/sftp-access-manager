"""Host-wide reservations for numeric owners of retained customer files."""
import json

from sftp_access_manager.linux.executor import (
    CommandExecutor, CommandFailedError, atomic_write_text_file, protected_path, protected_text,
)
from sftp_access_manager.linux.inventory import parse_passwd
from sftp_access_manager.linux.sshd import checked

RESERVATIONS = "/etc/sftp-manager/retired-uids.json"


def retired() -> set[int]:
    info = protected_path(RESERVATIONS, directory=False, missing=True)
    if not info:
        return set()
    values = json.loads(protected_text(RESERVATIONS))
    if (info.st_gid or info.st_mode & 0o7777 != 0o600 or not isinstance(values, list)
            or not all(type(uid) is int and 1000 <= uid < 65534 for uid in values)):
        raise ValueError("Invalid retired UID reservations")
    return set(values)


def reserve(uid: int) -> None:
    if type(uid) is not int or not 1000 <= uid < 65534:
        raise ValueError("Unsafe UID")
    values = retired() | {uid}
    atomic_write_text_file(RESERVATIONS, json.dumps(sorted(values)) + "\n", mode=0o600)
    if retired() != values:
        raise RuntimeError("Retired UID reservation not confirmed")


def allocation(executor: CommandExecutor) -> tuple[str, ...]:
    reserved = retired()
    if not reserved:
        return ()
    limits: dict[str, int] = {}
    for line in protected_text("/etc/login.defs").splitlines():
        fields = line.partition("#")[0].split()
        if fields and fields[0] in {"UID_MIN", "UID_MAX"}:
            limits[fields[0]] = int(fields[1])
    low, high = limits["UID_MIN"], limits["UID_MAX"]
    if not 1000 <= low <= high < 65534:
        raise ValueError("Review local UID allocation limits")
    local = {user.uid for user in parse_passwd(protected_text("/etc/passwd"))}
    # Avoid filling historical gaps below the last allocated regular UID.
    last = max((u for u in local if low <= u <= high), default=low - 1)
    for uid in range(last + 1, high + 1):
        if uid in reserved:
            continue
        try:
            checked(executor, ("getent", "passwd", str(uid)))
        except CommandFailedError as exc:
            if exc.result.returncode == 2:
                return "--uid", str(uid)
            raise
    raise ValueError("User manager blocked. Review exhausted UID range.")
