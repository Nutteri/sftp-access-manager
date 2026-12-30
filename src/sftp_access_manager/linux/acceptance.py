"""Non-mutating observations for a commissioned SFTP host."""
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux.executor import CommandExecutor, protected_path, protected_text
from sftp_access_manager.linux.host import group_id, jail_access
from sftp_access_manager.linux.host_accounts import account
from sftp_access_manager.linux.inventory import parse_authorized_keys, parse_passwd
from sftp_access_manager.linux.sshd import checked, verify_effective

COMMANDS = frozenset({"getent", "getfacl", "getenforce", "matchpathcon", "ssh-keygen", "id",
                      "passwd", "systemctl", "curl", "nginx", "/usr/sbin/sshd", "uname"})


def services(executor: CommandExecutor) -> None:
    for unit in ("sftp-manager-api.service", "sftp-manager-worker.service",
                 "sftp-manager-host.timer", "sftp-manager-scheduler.timer", "nginx.service"):
        checked(executor, ("systemctl", "is-enabled", "--quiet", unit))
        checked(executor, ("systemctl", "is-active", "--quiet", unit))
    for role in ("api", "worker", "scheduler", "host"):
        props = checked(executor, ("systemctl", "show", "sftp-manager-" + role + ".service",
                                   "--property=User,NoNewPrivileges,ProtectSystem,Result"))
        values = dict(line.split("=", 1) for line in props.splitlines() if "=" in line)
        if (values.get("User") != ("root" if role == "host" else "sftpm-" + role)
                or values.get("NoNewPrivileges") != "yes" or values.get("ProtectSystem") != "strict"
                or values.get("Result") != "success"):
            raise ValueError("Unexpected unit state")


def check_jail(executor: CommandExecutor, root: HostRoot, usernames: set[str]) -> None:
    info = protected_path(root.path, directory=True)
    gid = group_id(executor, root)
    if not info or info.st_mode & 0o7777 != 0o750 or info.st_gid != gid:
        raise ValueError("Jail metadata mismatch")
    jail_access(executor, root, require_scheduler=True)
    protected_path(root.keys, directory=True)
    for path in (root.path, root.keys):
        checked(executor, ("matchpathcon", "-V", path))
    local = parse_passwd(checked(executor, ("getent", "-s", "files", "passwd")))
    if any(user.gid == gid and user.username not in usernames for user in local):
        raise ValueError("Unregistered local account in jail")


def check_account(executor: CommandExecutor, root: HostRoot, username: str,
                  expected_keys: set[str]) -> None:
    if not account(executor, root, username):
        raise ValueError("Missing account")
    verify_effective(executor, root, username)
    path = root.key_file(username)
    try:
        info = protected_path(path, directory=False, missing=True)
    except FileNotFoundError:
        info = None
    if not info and not expected_keys:
        return
    if not info or info.st_mode & 0o7777 != 0o644 or info.st_gid != 0:
        raise ValueError("Key file metadata mismatch")
    checked(executor, ("matchpathcon", "-V", path))
    context = checked(executor, ("matchpathcon", "-n", path)).strip().split(":")
    if len(context) < 3 or context[2] != "ssh_home_t":
        raise ValueError("Unexpected key label")
    keys, errors = parse_authorized_keys(protected_text(path))
    if errors or {key.public_key for key in keys} != expected_keys:
        raise ValueError("Public key mismatch")
