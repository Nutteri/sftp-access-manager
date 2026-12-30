"""Safe, operator-driven reconciliation of registered chroots and SSH policy."""
from collections.abc import Sequence
from pathlib import PurePosixPath
import re

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux.executor import (
    CommandExecutor, CommandFailedError, atomic_write_text_file, data_parent_owner, protected_path, protected_text,
    provision_directory,
)
from sftp_access_manager.linux.login import check_root_login, require_login
from sftp_access_manager.linux.inventory import parse_passwd
from sftp_access_manager.linux.runtime_labels import require_mapping, verify_label, verify_root
from sftp_access_manager.linux.executor import confined_execution
from sftp_access_manager.linux.sshd import (
    HEADER, INCLUDE, MAIN, checked, reload_validated, render, revision, validate, verify_effective,
)

BACKUP = INCLUDE + ".previous"
COMMANDS = frozenset({"getent", "groupadd", "/usr/sbin/sshd", "/usr/bin/systemctl",
                      "getfacl", "setfacl", "getenforce", "matchpathcon", "restorecon", "ssh-keygen"})


def group_id(executor: CommandExecutor, root: HostRoot, *, create: bool = False) -> int:
    try:
        record = checked(executor, ("getent", "group", root.group))
    except CommandFailedError as exc:
        if not create or exc.result.returncode != 2:
            raise
        checked(executor, ("groupadd", "--system", root.group))
        record = checked(executor, ("getent", "group", root.group))
    fields = record.rstrip("\n").split(":")
    if len(fields) != 4 or fields[0] != root.group or fields[3] or not fields[2].isdigit():
        raise ValueError("Chroot groups must be dedicated primary groups without supplementary members")
    local = checked(executor, ("getent", "-s", "files", "group", root.group))
    if local != record or not 0 < int(fields[2]) < 65534:
        raise ValueError("Invalid local group identity")
    return int(fields[2])


def label(executor: CommandExecutor, path: str, *, key: bool = False) -> None:
    if key and confined_execution():
        verify_label(executor, path, "ssh_home_t")
        return
    if key:
        require_mapping(executor, path, "ssh_home_t")
    checked(executor, ("restorecon", path))
    checked(executor, ("matchpathcon", "-V", path))


def jail_access(executor: CommandExecutor, root: HostRoot, *, initialize: bool = False,
                require_scheduler: bool = False) -> None:
    # Only dedicated service identities may traverse without belonging to the jail group.
    base = {"user::rwx", "group::r-x", "other::---"}
    previous = base | {"user:sftpm-api:--x", "user:sftpm-worker:--x", "mask::r-x"}
    expected = previous | {"user:sftpm-scheduler:--x"}
    command = ("getfacl", "-cp", "--", root.path)
    entries = set(checked(executor, command).strip().splitlines())
    if initialize and entries in (base, previous):
        checked(executor, ("setfacl", "-m", "u:sftpm-api:--x,u:sftpm-worker:--x,u:sftpm-scheduler:--x", "--", root.path))
        entries = set(checked(executor, command).strip().splitlines())
    if entries != expected and (initialize or require_scheduler or entries != previous):
        raise ValueError("Unexpected chroot access or default ACL")


def prepare_data_parent(executor: CommandExecutor, root: HostRoot, *, create: bool) -> None:
    """Only initialize a new leaf. Require exact isolation on existing parents."""
    gid = group_id(executor, root)
    uid = int(checked(executor, ("id", "-u", "sftpm-worker")).strip())
    path = root.path + "/data"
    jail_access(executor, root, require_scheduler=True)
    require_mapping(executor, path, "user_home_t")
    if data_parent_owner(root, gid, uid, create=create):
        checked(executor, ("setfacl", "-m", "u:sftpm-api:--x,u:sftpm-scheduler:--x", "--", path))
        checked(executor, ("restorecon", path))
        data_parent_owner(root, gid, uid, create=False)
    entries = checked(executor, ("getfacl", "-cp", "--", path)).strip().splitlines()
    expected = {"user::rwx", "user:sftpm-api:--x", "user:sftpm-scheduler:--x",
                "group::--x", "mask::--x", "other::---"}
    if len(entries) != len(expected) or set(entries) != expected:
        raise ValueError("Review data parent traversal and default ACLs: " + path)
    verify_label(executor, path, "user_home_t")


def deploy_roots(executor: CommandExecutor, roots: Sequence[HostRoot]) -> None:
    if checked(executor, ("getenforce",)).strip() != "Enforcing":
        raise RuntimeError("Host provisioning requires enforcing SELinux")
    for root in roots:
        parent = str(PurePosixPath(root.path).parent)
        protected_path(parent, directory=True)
        require_mapping(executor, parent, "home_root_t")
        checked(executor, ("matchpathcon", "-V", parent))
        require_mapping(executor, root.path, "user_home_dir_t")
        require_mapping(executor, root.keys, "ssh_home_t")
    for folder in ("/var/lib/sftp-manager", "/var/lib/sftp-manager/keys"):
        provision_directory(folder, 0, 0o755)
        label(executor, folder, key=folder.endswith("/keys"))
    for root in roots:
        gid = group_id(executor, root, create=True)
        check_root_login(root)
        provision_directory(root.keys, 0, 0o755)
        label(executor, root.keys, key=True)
        protected_path(str(PurePosixPath(root.path).parent), directory=True)
        provision_directory(root.path, gid, 0o750, check_access_acl=False)
        jail_access(executor, root, initialize=True)
        label(executor, root.path)
        verify_root(executor, root, keys=True)


def snapshot() -> tuple[str, str]:
    original = protected_text(MAIN)
    active = [line.strip() for line in original.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    directive = "Include " + INCLUDE
    if not active or active[-1] != directive or active.count(directive) != 1:
        raise ValueError("Expected one terminal managed Include in sshd_config")
    previous = protected_text(INCLUDE) if protected_path(INCLUDE, directory=False, missing=True) else ""
    if previous and not previous.startswith(HEADER + "\n"):
        raise ValueError("Refusing to overwrite an unmanaged SSH include")
    return original, previous


def install_policy(executor: CommandExecutor, roots: Sequence[HostRoot], users: dict[str, set[str]],
                   confirmation: str, *, rollback: bool = False) -> None:
    original, previous = snapshot()
    candidate = protected_text(BACKUP) if rollback else render(roots)
    if not candidate.startswith(HEADER + "\n") or confirmation != revision(original, previous, candidate):
        raise ValueError("Missing or stale host plan confirmation")
    if protected_path(BACKUP, directory=False, missing=True) and not protected_text(BACKUP).startswith(HEADER + "\n"):
        raise ValueError("Unexpected SSH backup file")
    managed = {line for line in previous.splitlines() if line.startswith("Match Group ")}
    removed = managed.difference(candidate.splitlines())
    if removed and (not rollback or removed.difference("Match Group " + r.group for r in roots)):
        raise ValueError("Cannot drop an unregistered chroot from SSH policy")
    validate(executor)
    deploy_roots(executor, roots)
    accounts = parse_passwd(checked(executor, ("getent", "passwd")))
    targets: list[tuple[HostRoot, str]] = []
    for root in roots:
        gid = group_id(executor, root)
        for account in accounts:
            if account.gid == gid:
                if 'Match Group ' + root.group in removed:
                    raise ValueError('Cannot roll back a jail with active accounts')
                if (account.username not in users[root.path] or account.home != "/"
                        or account.shell != "/sbin/nologin" or not 1000 <= account.uid < 65534):
                    raise ValueError("Unexpected account in chroot group")
                require_login(root, account.username)
                targets.append((root, account.username))
    if snapshot() != (original, previous):
        raise RuntimeError("Host configuration changed while applying plan")
    if previous != candidate and not rollback:
        atomic_write_text_file(BACKUP, previous or HEADER + "\n", mode=0o600)
    try:
        atomic_write_text_file(INCLUDE, candidate, mode=0o600)
        label(executor, INCLUDE)
        validate(executor)
        config = checked(executor, ("/usr/sbin/sshd", "-T", "-f", MAIN))
        if not any(line.startswith("subsystem sftp ") for line in config.splitlines()):
            raise RuntimeError("Missing SFTP subsystem")
        for root, name in targets:
            verify_effective(executor, root, name)
        reload_validated(executor)
    except Exception:
        atomic_write_text_file(INCLUDE, previous or HEADER + "\n", mode=0o600)
        label(executor, INCLUDE)
        reload_validated(executor)
        raise


def fingerprints(executor: CommandExecutor) -> list[str]:
    output = checked(executor, ("/usr/sbin/sshd", "-T", "-f", MAIN))
    result: list[str] = []
    for line in output.splitlines():
        if line.startswith("hostkey "):
            path = line.split(" ", 1)[1]
            protected_path(path, directory=False)
            fields = checked(executor, ("ssh-keygen", "-lf", path, "-E", "sha256")).split()
            if len(fields) < 2 or not re.fullmatch("SHA256:[A-Za-z0-9+/]{43}", fields[1]):
                raise ValueError("Invalid host fingerprint")
            result.append(fields[1])
    if not result:
        raise ValueError("No SSH host keys configured")
    return result
