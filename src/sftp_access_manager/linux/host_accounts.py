"""Local-only accounts and public keys outside the writable SFTP namespace."""
from pathlib import PurePosixPath

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.validators import validate_linux_group_name, validate_linux_username
from sftp_access_manager.linux.authorized_keys import (
    AuthorizedKeyRemovalResult, AuthorizedKeysSyncResult, authorized_keys_content_without_key,
    merged_authorized_keys_content, normalize_desired_public_keys, normalize_public_key_line, validate_target_path,
)
from sftp_access_manager.linux.executor import (
    CommandExecutor, CommandFailedError, atomic_write_text_file, protected_path, protected_text,
    disconnect_sftp_sessions, provision_directory, request_manager,
)
from sftp_access_manager.linux.uid_reservations import allocation
from sftp_access_manager.linux.login import require_login
from sftp_access_manager.linux.host import group_id, label
from sftp_access_manager.linux.runtime_labels import require_mapping
from sftp_access_manager.linux.inventory import LinuxUserInventory, parse_passwd
from sftp_access_manager.linux.sshd import checked, verify_effective


def account(executor: CommandExecutor, root: HostRoot, name: str) -> LinuxUserInventory | None:
    validate_linux_username(name)
    try:
        record = checked(executor, ("getent", "passwd", name))
    except CommandFailedError as exc:
        if exc.result.returncode == 2:
            return None
        raise
    local = checked(executor, ("getent", "-s", "files", "passwd", name))
    users = parse_passwd(record)
    if record != local or len(users) != 1:
        raise ValueError("Expected one local SFTP account")
    user = users[0]
    if (user.username != name or user.shell != "/sbin/nologin" or user.home != "/"
            or user.gid != group_id(executor, root) or not 1000 <= user.uid < 65534):
        raise ValueError("Account is outside the managed chroot")
    return user


def provision_user(executor: CommandExecutor, root: HostRoot, name: str) -> LinuxUserInventory:
    user = account(executor, root, name)
    creating = user is None
    if not user:
        require_login(root, name, creating=True)
        if protected_path(root.keys + "/" + name, directory=True, missing=True):
            raise ValueError("Review retained key directory before reusing a target name")
        checked(executor, ("useradd", *allocation(executor), "--no-create-home", "--no-user-group", "--home-dir", "/",
                           "--shell", "/sbin/nologin", "--gid", root.group, "--", name))
        user = account(executor, root, name)
    if not user:
        raise RuntimeError("Account creation could not be verified")
    request_manager(root, name, user.uid, "create" if creating else "verify")
    require_login(root, name)
    verify_effective(executor, root, name)
    return user


def check_role(executor: CommandExecutor, group: str, *, creating: bool, expected_gid: int | None = None) -> None:
    validate_linux_group_name(group)
    if not group.startswith("sftp_"):
        raise ValueError("Host access groups require the reserved sftp_ namespace")
    try:
        record = checked(executor, ("getent", "group", group))
    except CommandFailedError as exc:
        if creating and exc.result.returncode == 2:
            return
        raise
    local = checked(executor, ("getent", "-s", "files", "group", group))
    fields = local.rstrip("\n").split(":")
    if record != local or len(fields) != 4 or fields[0] != group or not 1000 <= int(fields[2]) < 65534:
        raise ValueError("Expected a managed local access group")
    if expected_gid is not None and int(fields[2]) != expected_gid:
        raise ValueError("Managed group identity changed")


def manage_key(executor: CommandExecutor, root: HostRoot, name: str, *, target: str | None,
               keys: tuple[object, ...] | None = None, remove: str | None = None
               ) -> AuthorizedKeysSyncResult | AuthorizedKeyRemovalResult:
    validate_target_path(target, username=name)
    path = root.key_file(name)
    directory = str(PurePosixPath(path).parent)
    user = account(executor, root, name)
    if not user:
        raise ValueError("Missing target account")
    if remove is None:
        require_login(root, name)
        request_manager(root, name, user.uid, "verify")
        verify_effective(executor, root, name)
        require_mapping(executor, path, "ssh_home_t")
    for folder in (root.keys + "/" + name, directory):
        provision_directory(folder, 0, 0o755)
        label(executor, folder, key=True)
    exists = protected_path(path, directory=False, missing=True) is not None
    content = protected_text(path) if exists else ""
    if remove is not None:
        key = normalize_public_key_line(remove)
        updated, removed, count = authorized_keys_content_without_key(content, key)
    else:
        desired = normalize_desired_public_keys(keys or ())
        updated, count = merged_authorized_keys_content(content, desired)
    changed = content != updated or (not exists and remove is None)
    write = atomic_write_text_file(path, updated, mode=0o644) if changed else None
    if changed or exists:
        label(executor, path, key=True)
        if protected_text(path) != updated:
            raise RuntimeError("Public key readback mismatch")
    if remove is not None:
        # A retry must also close sessions if the earlier write succeeded but signalling failed.
        disconnect_sftp_sessions(root, name, user.uid)
        return AuthorizedKeyRemovalResult(name, path, directory, key, removed, not removed, count, write)
    return AuthorizedKeysSyncResult(username=name, path=path, directory_path=directory,
                                    desired_key_count=len(desired), preserved_key_count=count,
                                    changed=changed, atomic_update=write)
