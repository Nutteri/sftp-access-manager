"""Fail closed on ambiguous local login policy before granting SFTP access."""
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.session_identity import verify_mapping
from sftp_access_manager.core.validators import validate_linux_username
from sftp_access_manager.linux.executor import manager_masked, protected_path, protected_text, require_login_enforcement
from sftp_access_manager.linux.inventory import parse_passwd

BASE = "/etc/selinux/targeted/"
SEUSERS = BASE + "seusers"
PAM = "/etc/pam.d/sshd"
TRANSITION = "system_r:sshd_t:s0 sftpm_r:sftpm_session_t:s0"


def guard(root: HostRoot) -> tuple[str, str]:
    return (
        "account [success=ignore auth_err=1 default=die] pam_succeed_if.so quiet user ingroup " + root.group,
        "account requisite pam_exec.so quiet type=account /opt/sftp-manager/venv/bin/python"
        " -IB -m sftp_access_manager.runtime.login_guard " + root.path,
    )


def verify_stack(root: HostRoot) -> None:
    require_login_enforcement()
    if protected_text(BASE + "contexts/users/sftpm_u").strip() != TRANSITION:
        raise ValueError("Unexpected SSH login transition")
    lines = [" ".join(line.split()) for line in protected_text(PAM).splitlines()]
    sessions = [line for line in lines if line.lower().lstrip("-").startswith("session ")]
    opening = "session required pam_selinux.so open env_params"
    if (sessions.count(opening) != 1 or sessions[:1] != ["session required pam_selinux.so close"]
            or any(not line.startswith("session required ") for line in sessions[:sessions.index(opening)])):
        raise ValueError("Unexpected PAM SELinux session sequence")
    accounts = [line for line in lines if line.lower().lstrip("-").startswith("account ")]
    if accounts.count(guard(root)[0]) != 1 or accounts.count(guard(root)[1]) != 1:
        raise ValueError("Missing or repeated managed SSH admission guard")
    while len(accounts) >= 2 and accounts[0].startswith("account [success=ignore auth_err=1 default=die]"):
        other = HostRoot(accounts[1].split()[-1])
        if tuple(accounts[:2]) != guard(other):
            break
        if other == root:
            return
        accounts = accounts[2:]
    raise ValueError("Missing managed SSH admission guard")


def local_targets(root: HostRoot) -> tuple[int, tuple[str, ...]]:
    groups = [line.split(":") for line in protected_text("/etc/group").splitlines() if line]
    group, = (g for g in groups if g[0] == root.group)
    gid = int(group[2])
    if (len(group) != 4 or group[3] or not 0 < gid < 65534
            or sum(int(g[2]) == gid for g in groups) != 1):
        raise ValueError("Expected a dedicated local primary group")
    users = parse_passwd(protected_text("/etc/passwd"))
    names: list[str] = []
    for user in users:
        if user.gid != gid:
            continue
        if (user.home != "/" or user.shell != "/sbin/nologin" or not 1000 <= user.uid < 65534
                or sum(u.uid == user.uid or u.username == user.username for u in users) != 1):
            raise ValueError("Unexpected member of managed login group")
        names.append(validate_linux_username(user.username))
    return gid, tuple(sorted(names))


def check_target(root: HostRoot, name: str, mappings: str) -> None:
    validate_linux_username(name)
    verify_mapping(root, name, mappings)
    if protected_path(BASE + "logins/" + name, directory=False, missing=True):
        raise ValueError("Service-specific login override")
    for line in protected_text("/etc/group").splitlines():
        if not line:
            continue
        group, _, _, members = line.split(":")
        if name in members.split(",") and any(
                entry.strip().partition(":")[0] == "%" + group for entry in mappings.splitlines()):
            raise ValueError("Conflicting supplementary login mapping")


def require_login(root: HostRoot, name: str, *, creating: bool = False) -> None:
    verify_stack(root)
    _, names = local_targets(root)
    if not creating and name not in names:
        raise ValueError("Expected a local managed target")
    check_target(root, name, protected_text(SEUSERS))
    if not creating:
        user, = (u for u in parse_passwd(protected_text("/etc/passwd")) if u.username == name)
        if not manager_masked(user.uid):
            raise PermissionError("Qualify the dedicated account user manager before granting access")


def check_root_login(root: HostRoot) -> None:
    """Only an empty, uncommissioned jail may be staged before login setup."""
    _, names = local_targets(root)
    mappings = protected_text(SEUSERS)
    entries = [line for line in mappings.splitlines() if line.strip().partition(":")[0] == "%" + root.group]
    stack = protected_text(PAM)
    if not names and not entries and root.group not in stack and root.path not in stack:
        return
    verify_stack(root)
    if entries != ["%" + root.group + ":sftpm_u:s0"]:
        raise ValueError("Missing or conflicting group login mapping")
    for name in names:
        check_target(root, name, mappings)
