"""Validate a managed provisioning parent before approving any host side effect."""
from pathlib import PurePosixPath

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.onboarding import FOLDER_IDENTITY, safe_path
from sftp_access_manager.linux.executor import CommandExecutionError, actual_label
from sftp_access_manager.linux.inventory import LinuxInventoryError, LinuxInventoryService


def require_parent(inventory: LinuxInventoryService, root: str, parent: str) -> None:
    jail = HostRoot(root)
    path = PurePosixPath(parent)
    if not path.is_relative_to(root) or str(path) != parent or parent == root:
        raise ValueError("Choose a prepared directory inside the SFTP root")
    safe_path(parent[len(root):])
    current = PurePosixPath(root)
    try:
        for component in path.relative_to(root).parts:
            current /= component
            name = str(current)
            meta = inventory.filesystem(name)
            if inventory.managed_host and name.startswith(root + "/data/"):
                from sftp_access_manager.linux.executor import directory_walk
                with directory_walk(root, name) as pin:
                    if pin.missing:
                        raise ValueError("Missing protected provisioning parent")
                continue
            if (meta.path != name or meta.file_type != "directory" or meta.owner != FOLDER_IDENTITY
                    or meta.group != jail.group or meta.mode & 0o707 != 0o700 or meta.mode & 0o030 != 0o010):
                raise ValueError("Prepare a worker-owned parent with customer traversal and no shared write access")
            acl = inventory.acls(name, compare_masks=True)
            if (not any(e.entry_type == "group" and not e.qualifier and "x" in e.permissions for e in acl)
                    or any(e.default or e.path != name for e in acl)):
                raise ValueError("Check provisioning parent traversal and remove inherited default ACLs")
            if inventory.managed_host and name == root + "/data":
                for service in ("sftpm-api", "sftpm-scheduler"):
                    if [e.permissions for e in acl if e.entry_type == "user" and e.qualifier == service] != ["--x"]:
                        raise ValueError("Check data parent API and scheduler traversal")
                if [e.permissions for e in acl if e.entry_type == "mask"] != ["--x"]:
                    raise ValueError("Check data parent traversal mask")
            if inventory.managed_host and actual_label(name).split(":")[2:] != ["user_home_t", "s0"]:
                raise ValueError("Check the provisioning parent SELinux label")
    except (CommandExecutionError, LinuxInventoryError, OSError) as exc:
        raise ValueError("Cannot verify provisioning parent. Check directory and permissions") from exc
