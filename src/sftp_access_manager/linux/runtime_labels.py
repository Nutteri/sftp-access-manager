"""Read-only checks for the packaged SELinux layout."""
from pathlib import PurePosixPath

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux.executor import CommandExecutor, actual_label, confined_execution, directory_present
from sftp_access_manager.linux.sshd import checked


def require_mapping(executor: CommandExecutor, path: str, expected: str) -> None:
    context = checked(executor, ("matchpathcon", "-n", path)).strip().split(":")
    if len(context) < 3 or context[2] != expected:
        raise ValueError(f"Expected SELinux mapping {expected} for {path}")


def verify_label(executor: CommandExecutor, path: str, expected: str) -> None:
    if not confined_execution():
        require_mapping(executor, path, expected)
        checked(executor, ("matchpathcon", "-V", path))
        return
    # Compare role, type and MLS range. The creating SELinux user may differ.
    mapping = checked(executor, ("matchpathcon", "-n", path)).strip().split(":", 3)
    if (len(mapping) != 4 or mapping[2] != expected
            or actual_label(path).split(":", 3)[1:] != mapping[1:]):
        raise ValueError("Unexpected SELinux label or mapping")


def verify_root(executor: CommandExecutor, root: HostRoot, *, keys: bool) -> None:
    paths = [(str(PurePosixPath(root.path).parent), "home_root_t"), (root.path, "user_home_dir_t")]
    if keys:
        paths.extend([("/var/lib/sftp-manager/keys", "ssh_home_t"), (root.keys, "ssh_home_t")])
    for path, expected in paths:
        if not directory_present(path):
            raise ValueError("Missing SELinux managed directory")
        verify_label(executor, path, expected)


def verify_data(executor: CommandExecutor, root: HostRoot, path: str, *, creating: bool) -> None:
    target = PurePosixPath(path)
    parts = target.relative_to(root.path).parts
    if not parts or ".." in parts or str(target) != path:
        raise ValueError("Expected a normalized managed descendant")
    if checked(executor, ("getenforce",)).strip() != "Enforcing":
        raise RuntimeError("Managed writes require enforcing SELinux")
    verify_root(executor, root, keys=False)
    current = PurePosixPath(root.path)
    for part in parts:
        current /= part
        present = directory_present(str(current))
        if present:
            if confined_execution() and len(current.relative_to(root.path).parts) > 1:
                require_mapping(executor, str(current), "user_home_t")
                if actual_label(str(current)).split(":")[1:] != ["object_r", "sftpm_managed_dir_t", "s0"]:
                    raise ValueError("Missing protected directory label")
            else:
                verify_label(executor, str(current), "user_home_t")
        elif not creating:
            raise ValueError("Missing managed data directory")
        else:
            require_mapping(executor, str(current), "user_home_t")
