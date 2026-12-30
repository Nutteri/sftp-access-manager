"""Read-only, account-scoped discovery of live managed SSH processes."""
import argparse
from dataclasses import asdict, dataclass
import json

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.session_identity import verify_mapping
from sftp_access_manager.linux.executor import (
    CommandExecutor, RealCommandExecutor, installation_environment, observe_jailed_session,
    pinned_session_members, protected_text,
)
from sftp_access_manager.runtime.install_plan import ETC, Site
from sftp_access_manager.runtime.session_topology import COMMANDS, logind_scopes, verify_topology
from sftp_access_manager.runtime.session_transition import verify_identity, verify_target


@dataclass(frozen=True)
class Snapshot:
    ssh_service_children: int
    user_scope_children: int


def discover(executor: CommandExecutor, root: HostRoot, username: str, *, lab: bool = False) -> Snapshot:
    site = Site.model_validate_json(protected_text(ETC + "/site.json"))
    if root.path not in site.roots:
        raise ValueError("Unknown site root")
    verify_topology(executor, lab=lab)
    target = verify_target(executor, root, username)
    verify_mapping(root, username, protected_text("/etc/selinux/targeted/seusers"))
    registered = logind_scopes(executor, target.uid)
    with pinned_session_members(target.uid, lab=lab) as members:
        for pid in members:
            context, fields = observe_jailed_session(pid, target.uid, root)
            verify_identity(context, fields, target.gid)
        if verify_target(executor, root, username) != target:
            raise RuntimeError("Account changed during discovery")
        observed = {path for path in members.values() if path.startswith("/user.slice/")}
        if observed != registered or logind_scopes(executor, target.uid) != registered:
            raise RuntimeError("Discovery disagrees with logind")
        service = sum(path.startswith("/system.slice/") for path in members.values())
        result = Snapshot(service, len(members) - service)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--username", required=True)
    parser.add_argument("--lab", action="store_true", help="Use the isolated S5.3.2 SSH unit")
    args = parser.parse_args()
    try:
        installation_environment()
        executor = RealCommandExecutor(enable_real_execution=True, host_environment=True,
                                       allowed_commands=COMMANDS | frozenset({"getent", "getenforce", "semanage", "/usr/sbin/sshd"}))
        snapshot = discover(executor, HostRoot(args.root), args.username, lab=args.lab)
    except Exception as exc:
        print(json.dumps({"status": "indeterminate", "error": type(exc).__name__}))
        return 1
    print(json.dumps({"status": "observed", "lab": args.lab, **asdict(snapshot)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
