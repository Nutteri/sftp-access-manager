"""Operator-only check of one live internal SFTP login in an isolated lab."""
import argparse
import json

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.session_identity import CONTEXT, verify_identity
from sftp_access_manager.linux.executor import (
    CommandExecutor, RealCommandExecutor, installation_environment, observe_jailed_session,
)
from sftp_access_manager.linux.host_accounts import account
from sftp_access_manager.linux.inventory import LinuxUserInventory
from sftp_access_manager.linux.sshd import checked, verify_effective


def verify_target(executor: CommandExecutor, root: HostRoot, username: str) -> LinuxUserInventory:
    if checked(executor, ("getenforce",)).strip() != "Enforcing":
        raise ValueError("Enforcing SELinux required")
    if CONTEXT.split(":")[2] in checked(executor, ("semanage", "permissive", "-l")).split():
        raise ValueError("Permissive session domain")
    target = account(executor, root, username)
    if target is None:
        raise ValueError("Missing local account")
    verify_effective(executor, root, username)
    return target


def verify(executor: CommandExecutor, root: HostRoot, username: str, pid: int) -> None:
    target = verify_target(executor, root, username)
    context, fields = observe_jailed_session(pid, target.uid, root)
    verify_identity(context, fields, target.gid)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--username", required=True)
    parser.add_argument("--pid", required=True, type=int)
    args = parser.parse_args()
    installation_environment()
    executor = RealCommandExecutor(enable_real_execution=True, host_environment=True,
                                   allowed_commands=frozenset({"getent", "getenforce", "semanage", "/usr/sbin/sshd"}))
    verify(executor, HostRoot(args.root), args.username, args.pid)
    print(json.dumps({"context": CONTEXT, "capabilities_dropped": True, "jailed": True}))


if __name__ == "__main__":
    main()
