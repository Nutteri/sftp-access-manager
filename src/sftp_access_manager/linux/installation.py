"""Operator-only installation checks and fixed systemd operations."""
from collections.abc import Callable, Sequence

from sftp_access_manager.linux.executor import (
    CommandExecutor, CommandFailedError, atomic_write_text_file, protected_path, protected_text,
)
from sftp_access_manager.linux.host import COMMANDS as SSH_COMMANDS
from sftp_access_manager.linux.sshd import checked, validate

COMMANDS = SSH_COMMANDS | {"systemd-sysusers", "systemd-tmpfiles", "systemd-analyze", "nginx",
                            "systemctl", "id", "curl", "passwd"}
ACCOUNTS = ("sftpm-api", "sftpm-worker", "sftpm-scheduler")
ACTIVE = ("sftp-manager-api.service", "sftp-manager-worker.service", "sftp-manager-scheduler.timer")


def preflight(executor: CommandExecutor) -> None:
    release = dict(line.split("=", 1) for line in protected_text("/usr/lib/os-release").splitlines()
                   if "=" in line and not line.startswith("#"))
    if release.get("ID", "").strip('"') not in ("rocky", "rhel"):
        raise ValueError("Expected a Rocky or RHEL host")
    if checked(executor, ("getenforce",)).strip() != "Enforcing":
        raise RuntimeError("SELinux must be enforcing")
    validate(executor)
    checked(executor, ("nginx", "-t"))
    checked(executor, ("systemctl", "--version"))


def identities(executor: CommandExecutor, *, installed: bool) -> None:
    for name in ACCOUNTS:
        if not installed:
            for kind in ("passwd", "group"):
                try:
                    checked(executor, ("getent", kind, name))
                except CommandFailedError as exc:
                    if exc.result.returncode == 2:
                        continue
                    raise
                raise ValueError("Existing identity conflicts with " + name)
            continue
        record = checked(executor, ("getent", "passwd", name))
        group = checked(executor, ("getent", "group", name))
        user = record.strip().split(":")
        fields = group.strip().split(":")
        if (len(user) != 7 or len(fields) != 4 or user[0] != name or fields[0] != name
                or fields[3] or user[3] != fields[2] or min(int(user[2]), int(user[3])) <= 0
                or user[5:] != ["/nonexistent", "/usr/sbin/nologin"]
                or checked(executor, ("getent", "-s", "files", "passwd", name)) != record
                or checked(executor, ("getent", "-s", "files", "group", name)) != group
                or checked(executor, ("id", "-G", name)).split() != [user[3]]
                or checked(executor, ("passwd", "-S", name)).split()[1] not in ("L", "LK")):
            raise ValueError("Unsafe service identity " + name)


def matches(path: str, content: str, mode: int) -> bool:
    info = protected_path(path, directory=False, missing=True)
    if info is None:
        return False
    if info.st_mode & 0o7777 != mode or info.st_gid or protected_text(path) != content:
        raise ValueError("Conflicting installation file " + path)
    return True


def publish(path: str, content: str, mode: int) -> None:
    if not matches(path, content, mode):
        atomic_write_text_file(path, content, mode=mode)
        if not matches(path, content, mode):
            raise RuntimeError("Installation readback failed")


def verify_units(executor: CommandExecutor, paths: Sequence[str]) -> None:
    checked(executor, ("systemd-analyze", "verify", *paths))
    checked(executor, ("nginx", "-t"))


def health(executor: CommandExecutor, host: str) -> None:
    for unit in (*ACTIVE, "nginx.service"):
        checked(executor, ("systemctl", "is-active", "--quiet", unit))
    origin = "https://" + host
    curl = ("curl", "-q", "--noproxy", "*", "--silent", "--show-error", "--max-time", "5", "--tlsv1.3",
            "--resolve", host + ":443:127.0.0.1")
    body = checked(executor, (*curl, "--fail", "--retry", "4", "--retry-connrefused", origin + "/backend/health"))
    if body.strip() != '{"status":"ok"}':
        raise RuntimeError("Unexpected management API response")
    code = checked(executor, (*curl, "--output", "/dev/null", "--write-out", "%{http_code}",
                              origin + "/backend/users"))
    if code not in ("401", "403"):
        raise RuntimeError("Anonymous management access check failed")
    if "/assets/" not in checked(executor, (*curl, "--fail", origin + "/portal")):
        raise RuntimeError("Portal bundle unavailable")
    for path in ("/", "/portal", "/backend/health"):
        denied = checked(executor, (*curl, "--interface", "127.0.0.2",
                                   "--header", "X-Forwarded-For: 127.0.0.1",
                                   "--output", "/dev/null", "--write-out", "%{http_code}", origin + path))
        if denied != "403":
            raise RuntimeError("Management source restriction unconfirmed")


def activate(executor: CommandExecutor, host: str, readiness: Callable[[], None]) -> None:
    checked(executor, ("systemctl", "daemon-reload"))
    checked(executor, ("nginx", "-t"))
    checked(executor, ("systemctl", "start", *ACTIVE))
    checked(executor, ("systemctl", "reload-or-restart", "nginx.service"))
    health(executor, host)
    readiness()
    health(executor, host)
    checked(executor, ("systemctl", "enable", *ACTIVE, "nginx.service"))
