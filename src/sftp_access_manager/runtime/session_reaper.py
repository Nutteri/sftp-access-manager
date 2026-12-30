"""One confined, local termination request. No API, database or command dispatcher."""
from dataclasses import dataclass
import json
import sys

from sftp_access_manager.core.host_layout import HostRoot, host_roots
from sftp_access_manager.core.session_identity import verify_mapping
from sftp_access_manager.core.validators import validate_linux_username
from sftp_access_manager.linux.executor import (
    SessionChurn, protected_path, protected_text, reaper_request, terminate_managed_sessions,
)
from sftp_access_manager.linux.inventory import parse_passwd


@dataclass(frozen=True)
class Target:
    root: HostRoot
    username: str
    uid: int
    gid: int


def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field")
    return result


def parse_request(raw: str, profile: str) -> tuple[HostRoot, str]:
    request = json.loads(raw, object_pairs_hook=unique_fields)
    site = json.loads(profile, object_pairs_hook=unique_fields)
    if (not isinstance(request, dict) or set(request) != {"root", "username"}
            or not all(isinstance(value, str) for value in request.values())):
        raise ValueError("Expected root and username only")
    roots = site.get("roots") if isinstance(site, dict) else None
    root = HostRoot(request["root"])
    if not isinstance(roots, list) or root not in host_roots(roots):
        raise ValueError("Unknown root")
    return root, validate_linux_username(request["username"])


def resolve(root: HostRoot, username: str) -> Target:
    users = parse_passwd(protected_text("/etc/passwd"))
    user, = (u for u in users if u.username == username)
    if (not 1000 <= user.uid < 65534 or user.home != "/" or user.shell != "/sbin/nologin"
            or sum(u.uid == user.uid for u in users) != 1):
        raise ValueError("Not a unique managed local account")
    groups = [line.split(":") for line in protected_text("/etc/group").splitlines() if line]
    group, = (g for g in groups if g[0] == root.group or int(g[2]) == user.gid)
    if len(group) != 4 or group[0] != root.group or int(group[2]) != user.gid or group[3]:
        raise ValueError("Unexpected jail group")
    info = protected_path(root.path, directory=True)
    if not info or info.st_gid != user.gid or info.st_mode & 0o7777 != 0o750:
        raise ValueError("Unexpected jail ownership or permissions")
    verify_mapping(root, username, protected_text("/etc/selinux/targeted/seusers"))
    return Target(root, username, user.uid, user.gid)


def run() -> int:
    raw, site, lab = reaper_request()
    request = json.loads(raw, object_pairs_hook=unique_fields)
    uid = request.pop("uid")
    root, username = parse_request(json.dumps(request), site)
    target = resolve(root, username)
    if type(uid) is not int or target.uid != uid:
        raise ValueError("Account UID changed")

    def revalidate() -> None:
        if resolve(root, username) != target:
            raise RuntimeError("Account changed during termination")

    return terminate_managed_sessions(root, target.uid, target.gid, lab=lab, revalidate=revalidate)


def main() -> int:
    try:
        run()
    except Exception as exc:
        # Keep the socket protocol constant and never log request or process data.
        if isinstance(exc, SessionChurn):
            reason = "unstable-membership"
        elif isinstance(exc, PermissionError):
            reason = "permission-denied"
        elif isinstance(exc, ValueError):
            reason = "invalid-request-or-identity"
        elif isinstance(exc, OSError):
            reason = "host-observation"
        else:
            reason = "validation-or-exit"
        print("Session termination failed", reason, file=sys.stderr)
        print("NO")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
