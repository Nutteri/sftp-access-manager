"""Centralized command execution and dry-run rendering."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import date, datetime
import os
import ctypes
import hashlib
import json
import re
import socket
import struct
import signal
import time
from pathlib import PurePosixPath
import stat
import subprocess
import tempfile
from typing import Protocol, runtime_checkable

from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.service_domains import check_domain, check_inventory
from sftp_access_manager.core.session_identity import verify_identity
from sftp_access_manager.core.validators import validate_linux_username

READ_ONLY_COMMAND_ALLOWLIST = frozenset({"getent", "stat", "getfacl", "sestatus", "ls"})
AUTHORIZED_KEYS_READ_COMMAND_ALLOWLIST = READ_ONLY_COMMAND_ALLOWLIST | {"cat"}
AUTHORIZED_KEYS_SYNC_COMMAND_ALLOWLIST = AUTHORIZED_KEYS_READ_COMMAND_ALLOWLIST | {"chmod", "chown", "mkdir"}
DIRECTORY_CREATION_COMMAND_ALLOWLIST = READ_ONLY_COMMAND_ALLOWLIST | {"mkdir"}
GROUP_CREATION_COMMAND_ALLOWLIST = READ_ONLY_COMMAND_ALLOWLIST | {"groupadd"}
USER_DISABLE_COMMAND_ALLOWLIST = frozenset({"getent", "usermod"})
USER_LIFECYCLE_COMMAND_ALLOWLIST = USER_DISABLE_COMMAND_ALLOWLIST
USER_DELETION_COMMAND_ALLOWLIST = frozenset({"getent", "userdel"})
USER_CREATION_COMMAND_ALLOWLIST = READ_ONLY_COMMAND_ALLOWLIST | {"useradd"}
GROUP_MEMBERSHIP_COMMAND_ALLOWLIST = READ_ONLY_COMMAND_ALLOWLIST | {"gpasswd", "id", "usermod"}
ACL_COMMAND_ALLOWLIST = READ_ONLY_COMMAND_ALLOWLIST | {"setfacl"}
DEFAULT_COMMAND_TIMEOUT_SECONDS = 10.0
MAX_EXPIRY_DAYS = (date.max - date(1970, 1, 1)).days


@dataclass(frozen=True)
class CommandResult:
    """Result from a command invocation."""

    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    dry_run: bool = True

    @property
    def exit_code(self) -> int:
        """Return process exit code using domain terminology."""
        return self.returncode


@dataclass(frozen=True)
class DryRunResult:
    """Result from rendering a planned action."""

    action: PlannedAction
    command: tuple[str, ...]
    output: str


@dataclass(frozen=True)
class AtomicFileUpdateResult:
    """Result of one executor-bound atomic file update."""

    path: str
    bytes_written: int
    mode: int
    dry_run: bool = False


class Logger(Protocol):
    """Minimal logger protocol used by the dry-run executor."""

    def info(self, message: str) -> None:
        """Log an informational message."""


class CommandExecutor(Protocol):
    """Command executor abstraction for Linux integration modules."""

    def run(self, args: Sequence[str]) -> CommandResult:
        """Run or render command arguments."""


class DryRunCommandExecutor:
    """Non-executing command executor."""

    def __init__(self, *, logger: Logger | None = None) -> None:
        self.logger = logger

    def run(self, args: Sequence[str]) -> CommandResult:
        """Return dry-run command output without executing anything."""
        return run_command(args, logger=self.logger)


class CommandExecutionError(Exception):
    """Base error for command execution failures."""


class RealExecutionDisabledError(CommandExecutionError):
    """Raised when real execution is requested without explicit enablement."""


class InvalidCommandError(CommandExecutionError):
    """Raised when command arguments are not a safe argv sequence."""


class CommandNotAllowedError(CommandExecutionError):
    """Raised when a command is outside the read-only allowlist."""


class CommandTimeoutError(CommandExecutionError):
    """Raised when command execution exceeds its timeout."""

    def __init__(self, args: tuple[str, ...], timeout_seconds: float) -> None:
        super().__init__(f"command timed out after {timeout_seconds:g}s: {render_command(args)}")
        self.args_tuple = args
        self.timeout_seconds = timeout_seconds


class CommandFailedError(CommandExecutionError):
    """Raised when an allowed command exits unsuccessfully."""

    def __init__(self, result: CommandResult) -> None:
        super().__init__(f"command failed with exit code {result.exit_code}: {render_command(result.args)}")
        self.result = result


@runtime_checkable
class AccountExpiryReader(Protocol):
    def account_expiry_days(self, username: str) -> int | None: ...


def _expiry_days(lines: Iterable[bytes], username: str) -> int | None:
    """Parse only the target's local account expiry. Never report record contents."""
    prefix = validate_linux_username(username).encode("ascii") + b":"
    found = False
    days = None
    for row in lines:
        if not row.startswith(prefix):
            continue
        if found or row.count(b":") != 8 or b"\x00" in row:
            raise ValueError("Invalid local account record")
        found = True
        value = row.rsplit(b":", 2)[1]
        if value:
            if not value.isdigit() or len(value) > 7 or not 1 <= int(value) <= MAX_EXPIRY_DAYS:
                raise ValueError("Invalid local account expiry")
            days = int(value)
    if not found:
        raise ValueError("Missing local account record")
    return days


class RealCommandExecutor:
    """Subprocess-backed executor for explicitly enabled read-only commands."""

    def __init__(
        self,
        *,
        enable_real_execution: bool = False,
        allowed_commands: frozenset[str] = READ_ONLY_COMMAND_ALLOWLIST,
        timeout_seconds: float = DEFAULT_COMMAND_TIMEOUT_SECONDS,
        logger: Logger | None = None,
        host_environment: bool = False,
    ) -> None:
        self._directory: DirectoryPin | None = None
        self.directory_write_started = False
        self.host_environment = host_environment
        self.enable_real_execution = enable_real_execution
        self.allowed_commands = allowed_commands
        self.timeout_seconds = timeout_seconds
        self.logger = logger

    def account_expiry_days(self, username: str) -> int | None:
        """Return UTC days since 1970 or None for a verified empty expiry field."""
        if not self.enable_real_execution or not self.allowed_commands.intersection({"userdel", "usermod"}):
            raise CommandNotAllowedError("Account lifecycle access required")
        validate_linux_username(username)
        fd = os.open("/etc/shadow", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_nlink != 1 or info.st_mode & 0o027):
                raise PermissionError("Unsafe local account database")
            with os.fdopen(fd, "rb", buffering=8192, closefd=False) as source:
                return _expiry_days(source, username)
        finally:
            os.close(fd)

    def run(self, args: Sequence[str]) -> CommandResult:
        """Run an explicitly allowed command with shell disabled."""
        normalized_args = validate_argv(args)
        pin = self._directory
        if normalized_args[0] == "setfacl" and pin is None:
            raise CommandNotAllowedError("setfacl requires a reviewed directory")
        if not self.enable_real_execution:
            raise RealExecutionDisabledError("real command execution is disabled")
        if normalized_args[0] not in self.allowed_commands:
            raise CommandNotAllowedError(f"command is not allowlisted: {normalized_args[0]}")

        if normalized_args[0] == "groupdel" and (
            len(normalized_args) != 3 or normalized_args[1] != "--"
            or not re.fullmatch(r"sftp_[a-z0-9_-]{1,27}", normalized_args[2])
        ):
            raise CommandNotAllowedError("Only non-forced managed group deletion is allowed")

        if normalized_args[0] == "userdel" and (
            len(normalized_args) != 3 or normalized_args[1] != "--"
        ):
            raise CommandNotAllowedError("Only non-forced, file-preserving deletion is allowed")

        argv = list(normalized_args)
        forwarded: tuple[int, ...] = ()
        if pin and argv[0] in {"getfacl", "setfacl", "mkdir"}:
            pin.check(argv[-1])
            if argv[0] == "mkdir":
                return CommandResult(normalized_args, 0, "", "", False)
            argv[-1] = f"/proc/self/fd/{pin.fd}"
            forwarded = (pin.fd,)
            if argv[0] == "setfacl":
                self.directory_write_started = True
        try:
            completed = subprocess.run(
                argv,
                **({"pass_fds": forwarded} if forwarded else {}),
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                shell=False,
                check=False,
                **({"env": {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C", "TZ": "UTC",
                            **({"SYSTEMD_BYPASS_USERDB": "1", "SYSTEMD_NSS_DYNAMIC_BYPASS": "1"}
                               if confined_execution() else {})}} if self.host_environment
                   else {}),
            )
        except subprocess.TimeoutExpired as exc:
            raise CommandTimeoutError(normalized_args, self.timeout_seconds) from exc

        if forwarded and pin:
            pin.check(normalized_args[-1])
            completed.stdout = completed.stdout.replace(argv[-1], pin.path)
        result = CommandResult(
            args=normalized_args,
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            dry_run=False,
        )
        if self.logger is not None:
            self.logger.info(f"EXEC: {render_command(normalized_args)} -> {result.exit_code}")
        if result.exit_code != 0:
            raise CommandFailedError(result)
        return result


class AuthorizedKeysReadOnlyExecutor:
    """Executor wrapper that scopes cat to managed authorized_keys paths."""

    def __init__(self, delegate: CommandExecutor, *, managed_roots: Sequence[str]) -> None:
        self.delegate = delegate
        self.managed_roots = tuple(managed_roots)

    def run(self, args: Sequence[str]) -> CommandResult:
        """Run a read-only command after authorized_keys cat guardrails."""
        normalized_args = validate_argv(args)
        if normalized_args[0] == "cat":
            validate_authorized_keys_cat_command(normalized_args, managed_roots=self.managed_roots)
        return self.delegate.run(normalized_args)


def validate_worker_mount(root: str) -> None:
    """Cross-check the service manager's write boundary before live dispatch."""
    if normalize_scoped_inventory_path(root) != root or os.environ.get("SFTPM_WRITABLE_ROOT") != root:
        raise RuntimeError("Managed root does not match the worker write boundary")
    if os.path.realpath(root, strict=True) != root or not os.path.isdir(root):
        raise RuntimeError("Worker root must be a physical directory")
    if os.statvfs(root).f_flag & os.ST_RDONLY:
        raise RuntimeError("Worker root is mounted read-only")


def confined_execution() -> bool:
    return os.environ.get("SFTPM_DOMAIN_PROFILE") == "active"


def actual_label(path: str) -> str:
    if normalize_scoped_inventory_path(path) != path:
        raise ValueError("Expected a normalized path")
    return os.getxattr(path, "security.selinux", follow_symlinks=False).rstrip(b"\x00").decode("ascii")


def credential_instance(role: str, directory: str, domain: str | None) -> str | None:
    base = f"/run/credentials/sftp-manager-{role}"
    if directory == base + ".service":
        return None
    match = re.fullmatch(re.escape(base) + r"@(sftpm-[0-9a-f]{20})\.service", directory)
    if not match or domain != "active" or role not in {"worker", "host", "scheduler"}:
        raise RuntimeError("Missing service credential directory")
    return match[1]


def service_credentials(role: str) -> dict[str, str]:
    """Read the fixed, per-unit, read-only credential mount provided by systemd."""
    if role not in {"api", "worker", "host", "scheduler"} or os.name != "posix":
        raise RuntimeError("Expected a Linux service identity")
    import grp
    import pwd

    domain_profile = os.environ.get("SFTPM_DOMAIN_PROFILE")
    if domain_profile is not None:
        with open("/proc/self/attr/current", encoding="ascii") as current, open(
            "/sys/fs/selinux/enforce", encoding="ascii"
        ) as enforcing:
            check_domain(role, domain_profile, current.read().rstrip("\x00\n"), enforcing.read().strip())
    name = f"sftpm-{role}"
    uid = os.geteuid()
    gid = os.getegid()
    if role == "host":
        if any((uid, gid, os.getuid(), os.getgid())) or set(os.getgroups()) - {0}:
            raise RuntimeError("Host provisioning requires the dedicated system service")
    elif (not uid or not gid or os.getuid() != uid or os.getgid() != gid
            or pwd.getpwuid(uid).pw_name != name or grp.getgrgid(gid).gr_name != name
            or set(os.getgroups()) - {gid}):
        raise RuntimeError("Unexpected service identity or supplementary group")
    if any(key.upper().startswith(("SFTP_ACCESS_MANAGER_", "PG")) for key in os.environ):
        raise RuntimeError("Service environment must not override runtime settings")
    directory = os.environ.get("CREDENTIALS_DIRECTORY", "")
    instance = credential_instance(role, directory, domain_profile)
    expected = {"profile.json", "database-password"}
    if role == "api":
        expected.add("portal-key")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (info.st_uid not in {0, uid} or not _service_mode(info, 0o500)
                or not os.fstatvfs(fd).f_flag & os.ST_RDONLY or set(os.listdir(fd)) != expected):
            raise RuntimeError("Unsafe credential mount or unexpected credential set")
        profile = _credential(fd, "profile.json", uid)
        if instance and instance != HostRoot(json.loads(profile)["managed_root"]).group:
            raise RuntimeError("Credential root does not match service instance")
        if domain_profile == "inventory":
            check_inventory(role, profile)
        return {"profile.json": profile, **{key: _credential(fd, key, uid) for key in expected - {"profile.json"}}}
    finally:
        os.close(fd)


def _service_mode(info: os.stat_result, owner_mode: int) -> bool:
    # systemd can grant the service UID a named ACL, reflected in the group mask.
    mode = stat.S_IMODE(info.st_mode)
    return mode == owner_mode or (
        info.st_uid == info.st_gid == 0 and mode == (owner_mode | (owner_mode >> 3))
    )


def _credential(directory: int, name: str, uid: int) -> str:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, uid}
                or info.st_nlink != 1 or not _service_mode(info, 0o400) or info.st_size > 16384):
            raise RuntimeError("Unsafe credential metadata")
        value = os.read(fd, 16385).decode("utf-8").removesuffix("\n")
        if not value or "\x00" in value or (name != "profile.json" and ("\n" in value or "\r" in value)):
            raise RuntimeError("Invalid service credential")
        return value
    finally:
        os.close(fd)


def run_command(args: Sequence[str], *, logger: Logger | None = None) -> CommandResult:
    """Render a command as dry-run output without executing anything."""
    normalized_args = validate_argv(args)

    output = f"DRY RUN: {render_command(normalized_args)}"
    if logger is not None:
        logger.info(output)

    return CommandResult(
        args=normalized_args,
        returncode=0,
        stdout=output,
        stderr="",
    )


def validate_argv(args: Sequence[str]) -> tuple[str, ...]:
    """Validate and normalize command argv."""
    if isinstance(args, str | bytes):
        raise InvalidCommandError("command must be an argv sequence, not a string")
    normalized_args = tuple(args)
    if not normalized_args:
        raise InvalidCommandError("command arguments are required")
    for argument in normalized_args:
        if not isinstance(argument, str) or not argument:
            raise InvalidCommandError("command arguments must be nonempty strings")
        if "\x00" in argument:
            raise InvalidCommandError("command arguments must not contain NUL bytes")
    return normalized_args


def validate_authorized_keys_cat_command(args: tuple[str, ...], *, managed_roots: Sequence[str]) -> None:
    """Validate that cat targets only a managed authorized_keys file."""
    if len(args) != 2:
        raise InvalidCommandError("cat is allowed only for one authorized_keys path")
    path = normalize_scoped_inventory_path(args[1])
    parsed = PurePosixPath(path)
    if len(parsed.parts) < 3 or parsed.parts[-2:] != (".ssh", "authorized_keys"):
        raise CommandNotAllowedError("cat is allowed only for authorized_keys paths")
    roots = tuple(normalize_scoped_inventory_path(root) for root in managed_roots)
    if not roots:
        raise CommandNotAllowedError("cat requires at least one managed root")
    if not any(path_is_below(path, root) for root in roots):
        raise CommandNotAllowedError("cat path is outside configured managed roots")


def normalize_scoped_inventory_path(path: str) -> str:
    """Normalize an absolute POSIX path for executor scoping."""
    if not path:
        raise InvalidCommandError("path is required")
    if "\x00" in path or any(ord(character) < 32 for character in path):
        raise InvalidCommandError("path contains unsafe control characters")
    parsed = PurePosixPath(path)
    if not parsed.is_absolute():
        raise InvalidCommandError("path must be absolute")
    normalized_parts: list[str] = []
    for part in parsed.parts:
        if part in ("", "/", "."):
            continue
        if part == "..":
            raise InvalidCommandError("path traversal is not allowed")
        normalized_parts.append(part)
    normalized = PurePosixPath("/", *normalized_parts)
    if normalized != parsed:
        raise InvalidCommandError("path must already be normalized")
    return str(normalized)


def path_is_below(path: str, root: str) -> bool:
    """Return whether path is below root, excluding the root itself."""
    parsed_path = PurePosixPath(path)
    parsed_root = PurePosixPath(root)
    try:
        parsed_path.relative_to(parsed_root)
    except ValueError:
        return False
    return parsed_path != parsed_root


def atomic_write_text_file(path: str, content: str, *, mode: int) -> AtomicFileUpdateResult:
    """Atomically replace one normalized absolute text file.

    This is intentionally part of the executor boundary because it performs a
    host filesystem mutation that is not naturally expressible as a safe argv
    command without shell redirection.
    """
    normalized_path = normalize_scoped_inventory_path(path)
    if mode < 0 or mode > 0o777:
        raise InvalidCommandError("mode must be between 0000 and 0777")
    encoded = content.encode("utf-8")
    directory = os.path.dirname(normalized_path)
    basename = os.path.basename(normalized_path)
    if not directory or not basename:
        raise InvalidCommandError("path must include a directory and filename")

    temp_path: str | None = None
    fd = -1
    try:
        fd, temp_path = tempfile.mkstemp(prefix=f".{basename}.", suffix=".tmp", dir=directory)
        with os.fdopen(fd, "wb", buffering=8192) as handle:
            fd = -1
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, mode)
        os.replace(temp_path, normalized_path)
        temp_path = None
        fsync_directory(directory)
    finally:
        if fd >= 0:
            os.close(fd)
        if temp_path is not None:
            try:
                os.remove(temp_path)
            except FileNotFoundError:
                pass

    return AtomicFileUpdateResult(path=normalized_path, bytes_written=len(encoded), mode=mode)


@contextmanager
def host_lock(*, wait: bool = False) -> Iterator[None]:
    """Serialize host maintenance and helper invocations on this machine."""
    import fcntl

    if os.geteuid() != 0:
        raise PermissionError("Host maintenance requires a system operator")
    protected_path("/etc/sftp-manager", directory=True)
    fd = os.open("/etc/sftp-manager", os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        yield
    finally:
        os.close(fd)


def service_process_context(pid: int) -> str:
    if pid <= 1:
        raise ValueError("Expected a live service process")
    with open(f"/proc/{pid}/attr/current", buffering=8192, encoding="ascii") as source:
        return source.read().rstrip("\x00\n")


def local_audit_records(start: int) -> Iterator[bytes]:
    """Read bounded snapshots of the active Rocky audit log and its previous rotation."""
    active = "/var/log/audit/audit.log"
    initial = protected_path(active, directory=False)
    if not initial:
        raise RuntimeError("Missing audit log")
    for path in (active, active + ".1"):
        info = protected_path(path, directory=False, missing=True)
        if not info:
            break
        if info.st_size > 64 * 1024 * 1024:
            raise ValueError("Audit snapshot exceeds limit")
        with open(path, "rb") as source:
            if not os.path.samestat(info, os.fstat(source.fileno())):
                raise RuntimeError("Audit file changed")
            remaining = info.st_size
            covered = False
            while remaining:
                line = source.readline(min(remaining, 65536))
                if not line.endswith(b"\n"):
                    raise ValueError("Incomplete audit record")
                remaining -= len(line)
                yield line
                if path == active and not covered:
                    covered = int(line.split(b"msg=audit(", 1)[1].split(b".", 1)[0]) < start
        if covered:
            break
    if not os.path.samestat(initial, os.lstat(active)):
        raise RuntimeError("Audit rotation during collection")


def directory_present(path: str) -> bool:
    """Distinguish a missing component from a link, file or inaccessible directory."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("Expected a directory without symlinks")
    return True


def protected_path(path: str, *, directory: bool, missing: bool = False) -> os.stat_result | None:
    """Check all ancestors before accessing host-managed files. No writable ancestors."""
    normalized = normalize_scoped_inventory_path(path)
    if normalized != path:
        raise InvalidCommandError("Expected canonical path")
    node = PurePosixPath(normalized)
    for part in (*reversed(node.parents), node):
        try:
            info = os.lstat(part)
        except FileNotFoundError:
            if part == node and missing:
                return None
            raise
        expected = stat.S_ISDIR if part != node or directory else stat.S_ISREG
        if not expected(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PermissionError(f"Untrusted host path: {part}")
        if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
            raise PermissionError("Unexpected hard link")
    return info


@contextmanager
def isolated_sftp_fixture() -> Iterator[str]:
    """Restrict the native transport test to an unprivileged loopback-only namespace."""
    import socket

    if os.geteuid() == 0 or [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise PermissionError("Use a non-root private network namespace with only loopback")
    import pwd
    import re
    home = pwd.getpwuid(os.geteuid()).pw_dir
    if not re.fullmatch(r"/home/[a-zA-Z0-9._-]+", home) or os.path.realpath(home) != home:
        raise PermissionError("Expected a physical fixture user home")
    with tempfile.TemporaryDirectory(prefix=".sftpm-", dir=home) as directory:
        yield directory


def fixture_transfer(directory: str, server: str, host_key: str) -> CommandResult:
    """Connect one fixed batch client to a one-connection inetd-mode sshd."""
    from concurrent.futures import ThreadPoolExecutor
    import re
    import socket

    import pwd
    home = pwd.getpwuid(os.geteuid()).pw_dir
    if not re.fullmatch(re.escape(home) + r"/\.sftpm-[a-zA-Z0-9_-]+", directory):
        raise ValueError("Invalid fixture directory")
    if os.geteuid() == 0 or [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise PermissionError("Native test requires an isolated unprivileged network namespace")
    server = normalize_scoped_inventory_path(server)
    if os.path.basename(server) != "sshd" or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+", host_key):
        raise ValueError("Unexpected OpenSSH fixture")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        port = listener.getsockname()[1]
        known = directory + "/known_hosts"
        atomic_write_text_file(known, f"[127.0.0.1]:{port} {host_key}\n", mode=0o600)

        def serve() -> None:
            channel, _ = listener.accept()
            with channel:
                subprocess.run([server, "-i", "-e", "-f", directory + "/sshd_config"],
                               stdin=channel, stdout=channel, stderr=subprocess.PIPE,
                               timeout=15, shell=False, check=False)

        client = RealCommandExecutor(enable_real_execution=True, allowed_commands=frozenset({"sftp"}),
                                     host_environment=True, timeout_seconds=15)
        with ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(serve)
            try:
                result = client.run(("sftp", "-F", "/dev/null", "-P", str(port),
                                     "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + known,
                                     "-oGlobalKnownHostsFile=/dev/null", "-oIdentitiesOnly=yes",
                                     "-oIdentityAgent=none", "-oBatchMode=yes", "-oConnectTimeout=5",
                                     "-i", directory + "/client", "-b", directory + "/batch", "127.0.0.1"))
            except CommandFailedError as exc:
                result = exc.result
            task.result()
            return result


def installation_environment() -> None:
    """Require a clean operator environment for privileged installation."""
    import sys

    if os.name != "posix" or os.geteuid() != 0 or sys.version_info[:2] != (3, 12):
        raise RuntimeError("Run as root with Python 3.12")
    if any(name.upper().startswith(("PG", "SFTP_ACCESS_MANAGER_")) for name in os.environ):
        raise RuntimeError("Remove database and application environment overrides")
    os.umask(0o022)


def withdraw_new_proxy(expected: str) -> None:
    """Undo only a new, unchanged manager include when activation fails."""
    path = "/etc/nginx/conf.d/sftp-manager.conf"
    if not expected or protected_text(path) != expected:
        raise PermissionError("Proxy include changed during activation")
    os.remove(path)
    fsync_directory("/etc/nginx/conf.d")


def remove_account_keys(root: HostRoot, username: str) -> None:
    """Remove only the dedicated root-owned OpenSSH store under the host lock."""
    key = PurePosixPath(root.key_file(username))
    home, ssh = str(key.parent.parent), str(key.parent)
    protected_path(root.keys, directory=True)
    for directory, child in ((home, ".ssh"), (ssh, "authorized_keys")):
        info = protected_path(directory, directory=True, missing=True)
        if info is None:
            break
        if info.st_gid != 0 or set(os.listdir(directory)) - {child}:
            raise PermissionError("Unexpected account key directory contents or group")
    else:
        info = protected_path(str(key), directory=False, missing=True)
        if info is not None:
            if info.st_gid != 0:
                raise PermissionError("Unexpected account key file group")
            os.unlink(key)
            fsync_directory(ssh)
        os.rmdir(ssh)
        fsync_directory(home)
    if protected_path(home, directory=True, missing=True) is not None:
        os.rmdir(home)
        fsync_directory(root.keys)
    if protected_path(home, directory=True, missing=True) is not None:
        raise RuntimeError("Account key directory still present")


class SessionChurn(RuntimeError):
    """Retry discovery from scratch without reusing any process identity."""


def _session_matches(pid: int, uid: int, jail: str) -> bool:
    """Identify an internal-sftp child by kernel credentials, binary and chroot."""
    base = f"/proc/{pid}"
    with open(base + "/status", buffering=8192, encoding="utf-8", errors="replace") as status:
        ids = next(line.split()[1:] for line in status if line.startswith("Uid:"))
    if ids != [str(uid)] * 4:
        return False
    if not os.path.samefile(base + "/root", jail):
        return False
    binary = os.readlink(base + "/exe").removesuffix(" (deleted)")
    if binary not in {"/usr/sbin/sshd", "/usr/libexec/openssh/sshd-session"}:
        raise RuntimeError("Unrecognized process in target jail")
    return True


def observe_jailed_session(pid: int, uid: int, root: HostRoot) -> tuple[str, dict[str, str]]:
    """Observe one operator-selected child without enumerating or signalling processes."""
    import select

    if pid <= 1 or not 1000 <= uid < 65534:
        raise ValueError("Invalid session identifiers")
    protected_path(root.path, directory=True)
    fd = os.pidfd_open(pid)
    try:
        if not _session_matches(pid, uid, root.path):
            raise ValueError("Expected a jailed SSH child")
        context = service_process_context(pid)
        with open(f"/proc/{pid}/status", buffering=8192, encoding="ascii", errors="replace") as status:
            fields = {key: value.strip() for line in status for key, _, value in [line.partition(":")]
                      if key in {"CapEff", "CapPrm", "CapAmb", "CapInh", "Gid"}}
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        if (context != service_process_context(pid) or not _session_matches(pid, uid, root.path)
                or poller.poll(0)):
            raise SessionChurn("Session changed during observation")
        return context, fields
    finally:
        os.close(fd)


def session_candidates(uid: int, *, lab: bool) -> dict[int, str]:
    """Read only the SSH service and the account's systemd session scopes on cgroup v2."""
    import re

    if not 1000 <= uid < 65534:
        raise ValueError("Unsafe account UID")
    base = "/sys/fs/cgroup"
    protected_path(base + "/cgroup.controllers", directory=False)
    service = "/system.slice/" + ("sftpm-s532-sshd.service" if lab else "sshd.service")
    scopes = [service]
    parent = f"/user.slice/user-{uid}.slice"
    if protected_path(base + parent, directory=True, missing=True):
        for name in os.listdir(base + parent):
            if re.fullmatch(r"session-[A-Za-z0-9_-]+\.scope", name):
                scopes.append(parent + "/" + name)
    candidates: dict[int, str] = {}
    for scope in scopes:
        directory = base + scope
        protected_path(directory, directory=True)
        with os.scandir(directory) as entries:
            if any(entry.is_dir(follow_symlinks=False) for entry in entries):
                raise RuntimeError("Nested SSH or session cgroups require review")
        for line in protected_text(directory + "/cgroup.procs").splitlines():
            if not line.isdecimal() or int(line) <= 1 or int(line) in candidates:
                raise RuntimeError("Ambiguous cgroup membership")
            candidates[int(line)] = scope
        if scope not in candidates.values():
            if scope.startswith("/user.slice/"):
                raise SessionChurn("Empty session cgroup")
            raise RuntimeError("Empty SSH or session cgroup")
    return candidates


def _session_uids(pid: int) -> list[int]:
    with open(f"/proc/{pid}/status", buffering=8192, encoding="ascii", errors="replace") as status:
        ids = next(line.split()[1:] for line in status if line.startswith("Uid:"))
    if len(ids) != 4:
        raise RuntimeError("Incomplete process credentials")
    return [int(value) for value in ids]


@contextmanager
def pinned_session_members(uid: int, *, lab: bool = False) -> Iterator[dict[int, str]]:
    """Keep candidate identities stable through validation. Never export actionable handles."""
    import select

    initial = _reaper_candidates(uid, lab)
    poller = select.poll()
    members: dict[int, str] = {}
    with ExitStack() as stack:
        for pid, scope in initial.items():
            ids = _session_uids(pid)
            fd = os.pidfd_open(pid)
            stack.callback(os.close, fd)
            poller.register(fd, select.POLLIN)
            if ids != [uid] * 4 or _session_uids(pid) != ids:
                raise RuntimeError("Session credentials changing")
            with open(f"/proc/{pid}/cgroup", encoding="ascii") as source:
                if source.read().splitlines() != ["0::" + scope]:
                    raise RuntimeError("Session moved between cgroups")
            members[pid] = scope
        yield dict(members)
        final = _reaper_candidates(uid, lab)
        if initial != final:
            raise RuntimeError("Unstable session snapshot")
        for pid in final:
            ids = _session_uids(pid)
            if ids != [uid] * 4:
                raise RuntimeError("Unstable session credentials")
        if poller.poll(0):
            raise RuntimeError("Unstable session snapshot")


def reaper_request() -> tuple[str, str, bool]:
    """Accept only a socket instance with a sealed site profile."""
    directory = os.environ.get("CREDENTIALS_DIRECTORY", "")
    if (os.getuid() != 0 or os.geteuid() != 0 or not re.fullmatch(
            r"/run/credentials/sftp-manager-reaper@[^/]+\.service", directory)
            or not stat.S_ISSOCK(os.fstat(0).st_mode)
            or service_process_context(os.getpid()) != "system_u:system_r:sftpm_reaper_t:s0"):
        raise PermissionError("Expected the confined reaper unit")
    with open("/sys/fs/selinux/enforce", buffering=8192, encoding="ascii") as enforcing:
        if enforcing.read().strip() != "1":
            raise PermissionError("Enforcing SELinux required")
    with open("/proc/self/status", buffering=8192, encoding="ascii") as status:
        fields = dict(line.strip().split(":", 1) for line in status if ":" in line)
    if (fields["NoNewPrivs"].strip() != "1" or any(int(fields[k], 16) != 0x80020
            for k in ("CapEff", "CapPrm", "CapBnd"))):
        raise PermissionError("Unexpected reaper privileges")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (info.st_uid or not _service_mode(info, 0o500) or set(os.listdir(fd)) != {"profile.json"}
                or not os.fstatvfs(fd).f_flag & os.ST_RDONLY):
            raise PermissionError("Unsafe reaper credentials")
        with os.fdopen(0, "rb", closefd=False) as stream:
            data = stream.read(1025)
        if len(data) > 1024:
            raise ValueError("Oversized termination request")
        return (data.decode("ascii"), _credential(fd, "profile.json", 0),
                os.environ.get("SFTPM_REAPER_LAB") == "1")
    finally:
        os.close(fd)


def verify_sshd_process(pid: int) -> None:
    if (pid <= 1 or _session_uids(pid) != [0] * 4
            or os.readlink(f"/proc/{pid}/exe") != "/usr/sbin/sshd"
            or service_process_context(pid).split(":")[2] != "sshd_t"):
        raise ValueError("Unexpected SSH listener identity")


def verify_session_visibility() -> None:
    """The host procfs must expose all processes in the system manager's namespace."""
    if actual_label("/proc/1").split(":")[2] != "init_t":
        raise RuntimeError("Expected host systemd PID namespace")
    with open("/proc/self/mountinfo", encoding="ascii", errors="replace") as stream:
        mounts = [line.split() for line in stream if line.split()[4] == "/proc"]
    if len(mounts) != 1 or mounts[0][-3] != "proc" or mounts[0][3] != "/":
        raise RuntimeError("Unsupported procfs mount")
    options = mounts[0][5].split(",") + mounts[0][-1].split(",")
    if any(item.startswith("hidepid=") and item != "hidepid=0" for item in options):
        raise RuntimeError("Partial process visibility")


def _visible_targets(uid: int) -> set[int]:
    """Cross-check directory metadata independently of cgroup discovery.

    Only read process credentials inside the managed SELinux domain. In particular
    a non-dumpable task may have a root-owned proc directory.
    """
    verify_session_visibility()
    result: set[int] = set()
    for entry in os.listdir("/proc"):
        if not entry.isdecimal():
            continue
        pid = int(entry)
        path = "/proc/" + entry
        try:
            owner = os.stat(path, follow_symlinks=False).st_uid
            label = actual_label(path)
        except FileNotFoundError:
            continue  # vanished while listing, pinned candidates are checked separately
        if label.split(":")[2] == "sftpm_session_t":
            ids = _session_uids(pid)
            if uid in ids or owner == uid:
                if ids != [uid] * 4 or owner != uid:
                    raise RuntimeError("Ambiguous managed process identity")
                result.add(pid)
        elif owner == uid:
            raise RuntimeError("Unclassified process for managed UID")
    return result


def _reaper_candidates(uid: int, lab: bool) -> dict[int, str]:
    candidates = session_candidates(uid, lab=lab)
    targets = _visible_targets(uid)
    if not targets.issubset(candidates):
        raise RuntimeError("Managed process outside supported SSH cgroups")
    members = {pid: candidates[pid] for pid in targets}
    for scope in set(candidates.values()):
        if scope.startswith("/user.slice/") and scope not in members.values():
            raise SessionChurn("Unresolved user session scope")
    return members


def _confirm_member(pid: int, scope: str, root: HostRoot, uid: int, gid: int) -> None:
    with open(f"/proc/{pid}/cgroup", buffering=8192, encoding="ascii") as source:
        if source.read().splitlines() != ["0::" + scope]:
            raise RuntimeError("Session moved between cgroups")
    context, fields = observe_jailed_session(pid, uid, root)
    verify_identity(context, fields, gid)


def terminate_managed_sessions(root: HostRoot, uid: int, gid: int, *, lab: bool,
                               revalidate: Callable[[], None]) -> int:
    """Drain validated batches, allowing short-lived logind scopes to settle."""
    deadline = time.monotonic() + 12
    total = 0
    quiet = False
    while time.monotonic() < deadline:
        revalidate()
        try:
            count = _terminate_batch(root, uid, gid, lab=lab, revalidate=revalidate, limit=deadline)
        except SessionChurn:
            quiet = False
        else:
            total += count
            if count == 0 and quiet:
                return total
            quiet = count == 0
        time.sleep(0.15)
    raise SessionChurn("Session membership did not settle")


def _terminate_batch(root: HostRoot, uid: int, gid: int, *, lab: bool,
                     revalidate: Callable[[], None], limit: float) -> int:
    """Pin every process before validation and retain those handles through exit."""
    import select

    if not 1000 <= uid < 65534 or not 0 < gid < 65534:
        raise ValueError("Unsafe session identity")
    try:
        members = _reaper_candidates(uid, lab)
    except (FileNotFoundError, ProcessLookupError) as exc:
        raise SessionChurn("Discovery changed") from exc
    with ExitStack() as stack:
        poller = select.poll()
        handles: dict[int, int] = {}
        try:
            for pid, scope in members.items():
                fd = os.pidfd_open(pid)
                stack.callback(os.close, fd)
                poller.register(fd, select.POLLIN)
                handles[pid] = fd
                _confirm_member(pid, scope, root, uid, gid)
        except (FileNotFoundError, ProcessLookupError) as exc:
            raise SessionChurn("Candidate exited") from exc
        revalidate()
        try:
            if members != _reaper_candidates(uid, lab) or poller.poll(0):
                raise SessionChurn("Unstable session membership")
            for pid, scope in members.items():
                _confirm_member(pid, scope, root, uid, gid)
        except (FileNotFoundError, ProcessLookupError) as exc:
            raise SessionChurn("Candidate disappeared") from exc
        if poller.poll(0):
            raise SessionChurn("Session exited before signalling")
        if time.monotonic() >= limit:
            raise SessionChurn("Discovery budget exceeded")
        for fd in handles.values():
            try:
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            except ProcessLookupError:
                pass  # A sibling may have closed the whole connection.
        pending = set(handles.values())
        deadline = min(limit, time.monotonic() + 5)
        while pending:
            remaining = int((deadline - time.monotonic()) * 1000)
            if remaining <= 0:
                raise RuntimeError("Session termination not confirmed")
            for fd, event in poller.poll(remaining):
                if not event & select.POLLIN:
                    raise RuntimeError("Invalid process handle")
                pending.remove(fd)
                poller.unregister(fd)
        revalidate()
        # The outer loop requires two independent empty batches after exit.
    return len(members)


REAPER_SOCKET = "/run/sftp-manager-reaper.sock"


def check_new_reaper_socket() -> None:
    try:
        os.lstat(REAPER_SOCKET)
    except FileNotFoundError:
        return
    raise FileExistsError("Reaper socket already present")


def label_new_reaper_socket(executor: CommandExecutor) -> None:
    info = os.lstat(REAPER_SOCKET)
    if info.st_uid or info.st_gid or info.st_mode != stat.S_IFSOCK | 0o600:
        raise PermissionError("Unexpected reaper endpoint")
    if actual_label(REAPER_SOCKET) == "system_u:object_r:var_run_t:s0":
        result = executor.run(("restorecon", REAPER_SOCKET))
        if result.returncode or result.dry_run:
            raise RuntimeError("Could not label the new reaper socket")
    verify_reaper_socket()


def verify_reaper_socket() -> None:
    info = os.lstat(REAPER_SOCKET)
    if (info.st_uid or info.st_gid or info.st_mode != stat.S_IFSOCK | 0o600
            or actual_label(REAPER_SOCKET) != "system_u:object_r:sftpm_reaper_socket_t:s0"):
        raise PermissionError("Unsafe session reaper socket")


def disconnect_sftp_sessions(root: HostRoot, username: str, uid: int) -> None:
    """One bounded exchange per account. Never fall back to local signals."""
    verify_reaper_socket()
    payload = json.dumps({"root": root.path, "username": validate_linux_username(username), "uid": uid})
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(25)
        channel.connect(REAPER_SOCKET)
        # systemd owns the listener, even after handing the connection to the template.
        peer = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        if struct.unpack("iII", peer) != (1, 0, 0):
            raise PermissionError("Expected systemd session listener")
        channel.sendall(payload.encode())
        channel.shutdown(socket.SHUT_WR)
        with channel.makefile("rb") as stream:
            if stream.read(4) != b"OK\n":
                raise RuntimeError("Managed session termination unconfirmed")


def protected_files(directory: str) -> list[str]:
    protected_path(directory, directory=True)
    names = sorted(os.listdir(directory))
    for name in names:
        protected_path(str(PurePosixPath(directory, name)), directory=False)
    return names


def protected_digest(path: str) -> str:
    from hashlib import file_digest

    protected_path(path, directory=False)
    with open(path, "rb") as source:
        return file_digest(source, "sha256").hexdigest()


def protected_text(path: str) -> str:
    protected_path(path, directory=False)
    with open(path, buffering=8192, encoding="utf-8") as source:
        return source.read()


def data_parent_owner(root: HostRoot, gid: int, uid: int, *, create: bool) -> bool:
    """Create only an absent /data leaf below a protected chroot. Never adopt a tree."""
    jail = protected_path(root.path, directory=True)
    if (not jail or jail.st_gid != gid or stat.S_IMODE(jail.st_mode) != 0o750
            or uid <= 0 or gid <= 0):
        raise PermissionError("Unexpected data parent identity")
    path = root.path + "/data"
    if not directory_present(path):
        if not create:
            raise FileNotFoundError(path)
        os.mkdir(path, 0o700)
        with ExitStack() as stack:
            fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
            stack.callback(os.close, fd)
            if {"system.posix_acl_default", "system.posix_acl_access"}.intersection(os.listxattr(fd)):
                raise PermissionError("Unexpected inherited data ACL")
            os.fchmod(fd, 0o710)
            os.fchown(fd, uid, gid)
        return True
    info = os.lstat(path)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_gid != gid
            or stat.S_IMODE(info.st_mode) != 0o710 or info.st_dev != jail.st_dev):
        raise PermissionError("Review existing data parent " + path)
    return False


def provision_directory(path: str, gid: int, mode: int, *, check_access_acl: bool = True) -> None:
    """Create missing leaves. Existing trees are never taken over or recursively changed."""
    info = protected_path(path, directory=True, missing=True)
    if info is None:
        os.mkdir(path, 0o700)
        os.chown(path, 0, gid, follow_symlinks=False)
        os.chmod(path, mode)
        info = protected_path(path, directory=True)
    if not info or info.st_gid != gid or stat.S_IMODE(info.st_mode) != mode:
        raise PermissionError(f"Review ownership and permissions: {path}")
    if "system.posix_acl_default" in os.listxattr(path) or (
            check_access_acl and "system.posix_acl_access" in os.listxattr(path)):
        raise PermissionError(f"Unexpected ACL on protected directory: {path}")


def fsync_directory(path: str) -> None:
    """Best-effort fsync of a directory after atomic replacement."""
    directory_fd: int | None = None
    try:
        directory_fd = os.open(path, os.O_RDONLY)
        os.fsync(directory_fd)
    finally:
        if directory_fd is not None:
            os.close(directory_fd)


def render_command(args: Sequence[str]) -> str:
    """Render command arguments for human-readable dry-run output."""
    return " ".join(args)


def dry_run_action(action: PlannedAction, *, logger: Logger | None = None) -> DryRunResult:
    """Render a planned action as dry-run output without executing anything."""
    if action.kind is ActionKind.RETIRE_FOLDER:
        return DryRunResult(action=action, command=(), output="DRY RUN: deregister folder only, preserve directory")
    if action.kind in (ActionKind.SYNC_AUTHORIZED_KEYS, ActionKind.REMOVE_AUTHORIZED_KEY):
        command = ()
        if action.kind is ActionKind.SYNC_AUTHORIZED_KEYS:
            output = (
                "DRY RUN: sync_authorized_keys "
                f"target_user={_required_parameter(action, 'target_user')} "
                f"target_path={_required_parameter(action, 'target_path')} "
                f"keys={len(_desired_keys_for_action(action))}"
            )
        else:
            output = (
                "DRY RUN: remove_authorized_key "
                f"target_user={_required_parameter(action, 'target_user')} "
                f"target_path={_required_parameter(action, 'target_path')}"
            )
        if logger is not None:
            logger.info(output)
        return DryRunResult(action=action, command=command, output=output)

    command = command_for_action(action)
    output = f"DRY RUN: {render_command(command)}"
    if logger is not None:
        logger.info(output)
    return DryRunResult(action=action, command=command, output=output)


def dry_run_plan(plan: ActionPlan, *, logger: Logger | None = None) -> tuple[DryRunResult, ...]:
    """Render every planned action as dry-run output."""
    return tuple(dry_run_action(action, logger=logger) for action in plan.actions)


def command_for_action(action: PlannedAction) -> tuple[str, ...]:
    """Translate a planned action into a Linux command argv tuple."""
    if action.kind is ActionKind.DELETE_GROUP:
        return ("groupdel", "--", _required_parameter(action, "group"))
    if action.kind is ActionKind.CREATE_GROUP:
        return ("groupadd", _required_parameter(action, "group"))
    if action.kind in (ActionKind.ENABLE_USER, ActionKind.SET_USER_EXPIRY):
        expiry = action.parameters.get("expires_on")
        return ("usermod", "--expiredate", "-1" if expiry is None else str(expiry),
                "--", _required_parameter(action, "username"))
    if action.kind in (ActionKind.DISABLE_USER, ActionKind.SUSPEND_USER):
        return ("usermod", "--expiredate", "1970-01-02", "--", _required_parameter(action, "username"))
    if action.kind is ActionKind.DELETE_USER:
        return ("userdel", "--", _required_parameter(action, "username"))
    if action.kind is ActionKind.CREATE_USER:
        return ("useradd", _required_parameter(action, "username"))
    if action.kind is ActionKind.ADD_USER_TO_GROUP:
        return (
            "usermod",
            "-aG",
            _required_parameter(action, "group"),
            _required_parameter(action, "username"),
        )
    if action.kind is ActionKind.REMOVE_USER_FROM_GROUP:
        return (
            "gpasswd",
            "-d",
            _required_parameter(action, "username"),
            _required_parameter(action, "group"),
        )
    if action.kind in (ActionKind.CREATE_DIRECTORY, ActionKind.ENSURE_DIRECTORY, ActionKind.CREATE_FOLDER):
        path = _required_parameter(action, "path")
        mode = action.parameters.get("mode")
        if mode is None:
            return ("mkdir", "-p", path)
        if isinstance(mode, bool) or not isinstance(mode, int) or mode < 0 or mode > 0o777:
            raise ValueError(f"{action.kind} action requires valid integer parameter: mode")
        return ("mkdir", "-p", "-m", f"{mode:04o}", path)
    if action.kind in (ActionKind.REMOVE_ACL, ActionKind.REMOVE_DEFAULT_ACL):
        return acl_removal_command(
            _required_parameter(action, "path"), _required_parameter(action, "group"),
            default=action.kind is ActionKind.REMOVE_DEFAULT_ACL,
        )
    if action.kind is ActionKind.SET_ACL:
        return (
            "setfacl",
            "-m",
            _acl_spec_for_action(action),
            _required_parameter(action, "path"),
        )
    if action.kind is ActionKind.SET_DEFAULT_ACL:
        return (
            "setfacl",
            "-d",
            "-m",
            _acl_spec_for_action(action),
            _required_parameter(action, "path"),
        )
    raise ValueError(f"unsupported planned action kind: {action.kind}")


def acl_removal_command(path: str, group: str, *, default: bool) -> tuple[str, ...]:
    """Remove only one named entry, preserving the mask on every other entry."""
    flags = ("-d",) if default else ()
    return ("setfacl", "-n", *flags, "-x", f"g:{group}", path)


def _acl_spec_for_action(action: PlannedAction) -> str:
    target_type = _required_parameter(action, "target_type")
    target = _required_parameter(action, "target")
    permissions = _required_parameter(action, "permissions")
    if target_type == "group":
        return f"g:{target}:{permissions}"
    if target_type == "user":
        return f"u:{target}:{permissions}"
    raise ValueError(f"unsupported ACL target type: {target_type}")


def _required_parameter(action: PlannedAction, name: str) -> str:
    value = action.parameters.get(name)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{action.kind} action requires string parameter: {name}")
    return value


def _desired_keys_for_action(action: PlannedAction) -> tuple[object, ...]:
    value = action.parameters.get("desired_keys")
    if not isinstance(value, list | tuple):
        raise ValueError(f"{action.kind} action requires list parameter: desired_keys")
    return tuple(value)


def pam_login_user() -> str:
    """Only invoked by the managed sshd PAM account hook."""
    if (os.geteuid() != 0 or os.environ.get("PAM_SERVICE") != "sshd"
            or os.environ.get("PAM_TYPE") != "account"):
        raise PermissionError("Expected SSH PAM account validation")
    return validate_linux_username(os.environ["PAM_USER"])


def verify_kernel_login(name: str) -> None:
    """Ask the system SELinux resolver for the sshd service mapping and context."""
    import ctypes
    from sftp_access_manager.core.session_identity import CONTEXT

    lib = ctypes.CDLL("libselinux.so.1")
    string = ctypes.c_char_p
    output = ctypes.POINTER(string)
    lib.getseuser.argtypes = [string, string, output, output]
    lib.get_default_context_with_level.argtypes = [string, string, string, output]
    lib.freecon.argtypes = [string]
    lib.freecon.restype = None
    user, level, context = string(), string(), string()
    try:
        if (lib.security_getenforce() != 1
                or lib.getseuser(validate_linux_username(name).encode(), b"sshd",
                                 ctypes.byref(user), ctypes.byref(level)) != 0
                or user.value != b"sftpm_u" or level.value != b"s0"
                or lib.get_default_context_with_level(user, level, b"system_u:system_r:sshd_t:s0",
                                                      ctypes.byref(context)) < 0
                or context.value != CONTEXT.encode()):
            raise PermissionError("Unexpected effective SELinux login")
    finally:
        for value in (user, level, context):
            if value.value is not None:
                lib.freecon(value)


def require_login_enforcement() -> None:
    with open("/sys/fs/selinux/enforce", encoding="ascii") as source:
        if source.read().strip() != "1":
            raise PermissionError("Managed login requires enforcing SELinux")


def manager_masked(uid: int) -> bool:
    """Only an exact persistent, root-owned instance mask qualifies."""
    if type(uid) is not int or not 1000 <= uid < 65534:
        raise ValueError("Unsafe target UID")
    parent = "/etc/systemd/system"
    protected_path(parent, directory=True)
    path = f"{parent}/user@{uid}.service"
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISLNK(info.st_mode) or info.st_uid or info.st_gid or os.readlink(path) != "/dev/null":
        raise PermissionError("Unexpected user manager override")
    return True


def withdraw_deployment_file(path: str, expected: str) -> None:
    """Undo an unchanged, explicitly reviewed deployment file."""
    removable = {
        "/etc/systemd/system/sftp-manager-qualification.path",
        "/etc/systemd/system/sftp-manager-qualification.service",
        "/etc/systemd/system/sftp-manager-reaper.socket",
        "/etc/systemd/system/sftp-manager-reaper@.service",
        "/etc/selinux/targeted/contexts/users/sftpm_u",
        *("/etc/sftp-manager/deployment-" + phase + ".json" for phase in ("inventory", "prepare", "activate")),
        *("/etc/systemd/system/sftp-manager-" + role + ".service.d/50-sftpm-domain.conf"
          for role in ("api", "worker", "host", "scheduler")),
    }
    if re.fullmatch(
        r"/etc/(?:sftp-manager/(?:worker|host|scheduler)/sftpm-[0-9a-f]{20}\.json"
        r"|systemd/system/sftp-manager-(?:(?:host|scheduler)@sftpm-[0-9a-f]{20}\.timer"
        r"|(?:worker|host|scheduler)@sftpm-[0-9a-f]{20}\.service))", path
    ):
        removable.add(path)
    if path not in removable or not expected or protected_text(path) != expected:
        raise PermissionError("Unexpected deployment file")
    os.unlink(path)
    fsync_directory(str(PurePosixPath(path).parent))

MANAGER_REQUEST = "/.manager-request"
MANAGER_REPLY = "/.manager-reply"


def request_manager(root: HostRoot, username: str, uid: int, operation: str) -> None:
    """One bounded, correlated handoff under the existing exclusive host lock."""
    if type(uid) is not int or not 1000 <= uid < 65534 or operation not in {"create", "verify", "release", "reserve_gid"}:
        raise ValueError("Invalid manager request")
    name = validate_linux_username(username)
    request, reply = root.keys + MANAGER_REQUEST, root.keys + MANAGER_REPLY
    if protected_path(request, directory=False, missing=True) or protected_path(reply, directory=False, missing=True):
        raise PermissionError("User manager blocked by an unfinished request. Review the host handoff.")
    token = os.urandom(24).hex()
    atomic_write_text_file(request, json.dumps([token, operation, name, uid]), mode=0o600)
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if not protected_path(request, directory=False, missing=True):
            result = protected_text(reply)
            if result not in (token + ":ok", token + ":blocked"):
                raise PermissionError("User manager response mismatch")
            os.unlink(reply)
            if result != token + ":ok":
                raise PermissionError("User manager blocked. Review UID ownership, lingering and persistent mask state.")
            return
        time.sleep(0.1)
    raise TimeoutError("User manager response timed out. Review the manager path unit and request before retrying.")


def manager_request(root: HostRoot) -> tuple[str, str, str, int] | None:
    path = root.keys + MANAGER_REQUEST
    info = protected_path(path, directory=False, missing=True)
    if not info:
        return None
    if (info.st_gid or info.st_mode & 0o7777 != 0o600 or info.st_size > 256
            or not 0 <= time.time() - info.st_mtime < 15):
        raise PermissionError("Unsafe or expired manager request")
    values = json.loads(protected_text(path))
    if not isinstance(values, list) or len(values) != 4:
        raise ValueError("Malformed manager request")
    token, operation, name, uid = values
    if (not re.fullmatch("[a-f0-9]{48}", token) or operation not in {"create", "verify", "release", "reserve_gid"}
            or type(uid) is not int or not 1000 <= uid < 65534):
        raise ValueError("Invalid manager request")
    return token, operation, validate_linux_username(name), uid


def answer_manager(root: HostRoot, token: str, success: bool) -> None:
    path = root.keys + MANAGER_REQUEST
    if json.loads(protected_text(path))[0] != token:
        raise PermissionError("Manager request changed")
    reply = root.keys + MANAGER_REPLY
    if protected_path(reply, directory=False, missing=True):
        raise PermissionError("Uncollected manager response")
    atomic_write_text_file(reply, token + (":ok" if success else ":blocked"), mode=0o600)
    os.unlink(path)


def manager_stamp(uid: int) -> str:
    if not manager_masked(uid):
        raise PermissionError("Missing manager mask")
    info = os.lstat(f"/etc/systemd/system/user@{uid}.service")
    return f"{info.st_ino}:{info.st_ctime_ns}"


def manager_scope() -> tuple[set[str], set[str]]:
    require_login_enforcement()
    with open("/proc/self/status", encoding="ascii") as status:
        fields = dict(line.strip().split(":", 1) for line in status if ":" in line)
    if (fields["NoNewPrivs"].strip() != "1" or any(int(fields[k], 16) for k in ("CapEff", "CapPrm", "CapBnd"))
            or os.access("/etc/shadow", os.R_OK, effective_ids=True)):
        raise PermissionError("Unexpected manager privileges")
    groups = set(os.environ["SFTPM_MANAGER_ROOTS"].split(","))
    operations = set(os.environ["SFTPM_MANAGER_OPERATIONS"].split(","))
    if (os.geteuid() != 0 or not all(re.fullmatch("sftpm-[a-f0-9]{20}", group) for group in groups)
            or not operations <= {"create", "release", "verify", "reserve_gid"}):
        raise PermissionError("Invalid manager service configuration")
    return groups, operations


def https_expiry() -> datetime:
    """Read the fixed public chain configured by the nginx deployment template."""
    from cryptography import x509

    with open("/etc/sftp-manager/fullchain.pem", "rb") as chain:
        return x509.load_pem_x509_certificate(chain.read(256 * 1024)).not_valid_after_utc


def database_expiry(host: str, port: int, *, verify: bool = False) -> datetime:
    """Observe a public leaf only. The independent monitor also requires chain and host validation."""
    from cryptography import x509

    return x509.load_der_x509_certificate(_database_leaf(host, port, verify=verify)).not_valid_after_utc


def verified_database_leaf(host: str, port: int) -> bytes:
    return _database_leaf(host, port, verify=True)


def _database_leaf(host: str, port: int, *, verify: bool) -> bytes:
    import ssl

    if verify:
        context = ssl.create_default_context(cafile="/etc/sftp-manager/database-ca.pem")
        context.minimum_version = ssl.TLSVersion.TLSv1_3
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=1.5) as raw:
        raw.sendall(struct.pack("!II", 8, 80877103))
        if raw.recv(1) != b"S":
            raise ValueError("Database TLS unavailable")
        with context.wrap_socket(raw, server_hostname=host) as channel:
            leaf = channel.getpeercert(binary_form=True)
            if not leaf:
                raise ValueError("No certificate")
            return leaf


def capacity_percent(path: str) -> int:
    """Minimum available block and inode percentage on a configured volume."""
    canonical = normalize_scoped_inventory_path(path)
    if canonical != path or os.path.realpath(path, strict=True) != canonical:
        raise ValueError("Unexpected volume path")
    fs = os.statvfs(canonical)
    return min(100 * fs.f_bavail // fs.f_blocks, 100 * fs.f_favail // fs.f_files)


def management_response(host: str) -> datetime:
    """Check the live TLS endpoint and return its leaf expiry without collecting a body."""
    from cryptography import x509

    return x509.load_der_x509_certificate(verified_management_leaf(host)).not_valid_after_utc


def verified_management_leaf(host: str) -> bytes:
    """Return the peer leaf from the same verified connection as the health check."""
    import http.client
    import ssl

    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host):
        raise ValueError("Invalid management hostname")
    with socket.create_connection(("127.0.0.1", 443), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=host) as channel:
            leaf = channel.getpeercert(binary_form=True)
            channel.sendall(b"GET /backend/health HTTP/1.1\r\nHost: " + host.encode("ascii")
                            + b"\r\nConnection: close\r\n\r\n")
            with http.client.HTTPResponse(channel) as response:
                response.begin()
                if not leaf or response.status != 200 or response.read(256).strip() != b'{"status":"ok"}':
                    raise ValueError("Unhealthy API")
                return leaf


def transfer_probe(host: str, user: str, directory: str, *, control: bool) -> bool:
    """Probe one pinned disposable SFTP identity. Only an explicit auth denial returns False."""
    if (os.geteuid() == 0 or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", host)
            or not re.fullmatch(r"/[A-Za-z0-9_./-]+", directory)
            or normalize_scoped_inventory_path(directory) != directory
            or os.path.realpath(directory, strict=True) != directory):
        raise ValueError("Invalid client fixture")
    validate_linux_username(user)
    key = directory + ("/control" if control else "/subject")
    known = directory + "/known_hosts"
    for path in (directory, key, known):
        info = os.lstat(path)
        expected = stat.S_ISDIR if path == directory else stat.S_ISREG
        if (not expected(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or (path != directory and info.st_nlink != 1)):
            raise PermissionError("Unsafe client fixture")
    result = subprocess.run(
        ["/usr/bin/sftp", "-F", "/dev/null", "-P", "22", "-oStrictHostKeyChecking=yes",
         "-oUserKnownHostsFile=" + known, "-oGlobalKnownHostsFile=/dev/null", "-oUpdateHostKeys=no",
         "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oBatchMode=yes", "-oConnectTimeout=4",
         "-oPreferredAuthentications=publickey", "-i", key, "-b", "-", user + "@" + host],
        input=b"pwd\nbye\n", timeout=8, shell=False, check=False, capture_output=True,
        env={"PATH": "/usr/bin", "LC_ALL": "C"})
    if result.returncode == 0 and b"Remote working directory:" in result.stdout:
        return True
    if (result.returncode != 0 and b"Permission denied (publickey" in result.stderr
            and not any(word in result.stderr for word in (b"Warning:", b"Load key", b"not accessible",
                                                             b"bad permissions", b"error in libcrypto"))):
        return False
    raise RuntimeError("Indeterminate client observation")


class _Handle(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint), ("kind", ctypes.c_int), ("value", ctypes.c_ubyte * 128)]


def _object_id(fd: int) -> tuple[int, bytes]:
    """Opaque generation-bearing identity. Mount IDs are local to the current walk."""
    libc = ctypes.CDLL(None, use_errno=True)
    # Linux statfs magic is the first native long. Keep space for the full ABI.
    stats = (ctypes.c_long * 64)()
    if libc.fstatfs(fd, ctypes.byref(stats)) or stats[0] not in (0x58465342, 0xEF53):
        raise ValueError("Use a qualified XFS or ext4 filesystem")
    handle = _Handle(128)
    mount = ctypes.c_int()
    if libc.name_to_handle_at(fd, b"", ctypes.byref(handle), ctypes.byref(mount), 0x1000):
        raise OSError(ctypes.get_errno(), "Directory handles unavailable")
    # XFS and ext4 use exportfs inode + generation handles.
    if (handle.kind, handle.size) not in ((1, 8), (0x81, 12)):
        raise ValueError("Unsupported directory handle")
    fs = os.fstatvfs(fd).f_fsid
    if not fs:
        raise ValueError("Missing filesystem identity")
    return mount.value, struct.pack("!QII", fs, handle.kind, handle.size) + bytes(handle.value[:handle.size])


@dataclass(frozen=True)
class DirectoryPin:
    root: str
    path: str
    fd: int
    digest: str
    missing: int

    def check(self, path: str) -> None:
        if path != self.path or self.missing:
            raise ValueError("Directory scope changed")
        with directory_walk(self.root, self.path) as current:
            if current.missing or current.digest != self.digest or not os.path.samestat(
                    os.fstat(self.fd), os.fstat(current.fd)):
                raise ValueError("Directory identity changed. Inspect before retrying")


@contextmanager
def directory_walk(root: str, path: str) -> Iterator[DirectoryPin]:
    """Traverse without following links. Never pass a user pathname to an ACL writer."""
    import pwd
    trusted = pwd.getpwnam("sftpm-worker").pw_uid
    base, target = PurePosixPath(root), PurePosixPath(path)
    parts = target.relative_to(base).parts
    if (base.anchor != "/" or base == PurePosixPath("/") or ".." in target.parts
            or str(base) != root or str(target) != path or len(parts) < 2 or parts[0] != "data"):
        raise ValueError("Expected a normalized managed folder below data")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as stack:
        fd = os.open("/", flags)
        stack.callback(os.close, fd)
        for part in base.parts[1:]:
            fd = os.open(part, flags, dir_fd=fd)
            stack.callback(os.close, fd)
        info = os.fstat(fd)
        if info.st_uid or info.st_mode & 0o022:
            raise ValueError("Untrusted jail")
        _, anchor = _object_id(fd)
        digest = hashlib.sha256(b"directory-v1" + path.encode() + b"\x00" + anchor)
        for index, part in enumerate(parts):
            try:
                fd = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if index == 0:
                    raise ValueError("Missing managed data anchor") from None
                yield DirectoryPin(root, path, fd, digest.hexdigest(), len(parts) - index)
                return
            stack.callback(os.close, fd)
            mount, identity = _object_id(fd)
            info = os.fstat(fd)
            label = os.getxattr(f"/proc/self/fd/{fd}", "security.selinux").split(b":")[2]
            if not index:
                # systemd may bind-mount data as the only writable subtree.
                boundary, owner = mount, info.st_uid
                if owner != trusted or label != b"user_home_t" or info.st_mode & 0o022:
                    raise ValueError("Untrusted data anchor")
            elif mount != boundary or info.st_uid != owner or label != b"sftpm_managed_dir_t":
                raise ValueError("Unprotected directory or unexpected mount. Operator review required")
            digest.update(identity)
        yield DirectoryPin(root, path, fd, digest.hexdigest(), 0)


@contextmanager
def reviewed_directory(executor: RealCommandExecutor, root: str, path: str,
                       digest: str, missing: int, mode: int = 0o700) -> Iterator[DirectoryPin]:
    if (not executor.enable_real_execution or executor._directory is not None
            or getattr(executor, "root", None) != root or not confined_execution()
            or not getattr(executor, "host", None)):
        raise ValueError("Directory protection unavailable")
    with ExitStack() as stack:
        pin = stack.enter_context(directory_walk(root, path))
        if (pin.digest, pin.missing) != (digest, missing):
            raise ValueError("Directory changed since review")
        if missing and "mkdir" not in executor.allowed_commands:
            raise CommandNotAllowedError("Directory creation disabled")
        for part in PurePosixPath(path).parts[-missing:] if missing else ():
            if os.fstat(pin.fd).st_uid != os.geteuid():
                raise ValueError("Untrusted directory owner")
            if mode not in (0o700, 0o750):
                raise ValueError("Unexpected directory mode")
            executor.directory_write_started = True
            os.mkdir(part, mode=mode, dir_fd=pin.fd)
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=pin.fd)
            stack.callback(os.close, child)
            next_pin = stack.enter_context(directory_walk(root, path))
            if next_pin.missing != pin.missing - 1 or not os.path.samestat(os.fstat(child), os.fstat(next_pin.fd)):
                raise ValueError("Directory changed during creation")
            pin = next_pin
            # Only the inventory services need traversal. Preserve inherited ACLs.
            traversal = "u:sftpm-api:--x,u:sftpm-scheduler:--x"
            if mode == 0o750:
                traversal += ",g::r-x"
            subprocess.run(["setfacl", "-m", traversal,
                            f"/proc/self/fd/{child}"], pass_fds=(child,), shell=False,
                           timeout=executor.timeout_seconds, capture_output=True, check=True)
        pin.check(path)
        executor._directory = pin
        try:
            yield pin
            pin.check(path)
        finally:
            executor._directory = None


def bootstrap_traversal(executor: CommandExecutor, root: HostRoot, *, data: bool) -> None:
    """Installer only. No caller-supplied ACL, role, or customer directory."""
    entries = ("u:sftpm-api:--x,u:sftpm-scheduler:--x" if data else
               "u:sftpm-api:--x,u:sftpm-worker:--x,u:sftpm-scheduler:--x")
    path = root.path + ("/data" if data else "")
    if not isinstance(executor, RealCommandExecutor):
        executor.run(("setfacl", "-m", entries, "--", path))
        return
    if (not executor.enable_real_execution or not executor.host_environment
            or "setfacl" not in executor.allowed_commands or os.geteuid() != 0):
        raise CommandNotAllowedError("Installer traversal only")
    import pwd
    owner = pwd.getpwnam("sftpm-worker").pw_uid if data else 0
    protected_path(root.path, directory=True)
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        info = os.fstat(fd)
        if info.st_uid != owner or stat.S_IMODE(info.st_mode) != (0o710 if data else 0o750):
            raise PermissionError("Unexpected installation anchor")
        subprocess.run(["/usr/bin/setfacl", "-m", entries, "--", f"/proc/self/fd/{fd}"],
                       pass_fds=(fd,), check=True, shell=False, timeout=executor.timeout_seconds,
                       capture_output=True, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
        if not os.path.samestat(info, os.lstat(path)):
            raise PermissionError("Installation anchor changed")
    finally:
        os.close(fd)
