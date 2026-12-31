"""Review dedicated SELinux group logins for the protected site, under the host lock."""
import argparse
from dataclasses import dataclass
from hashlib import sha256
import json

from sftp_access_manager.core.host_layout import HostRoot, host_roots
from sftp_access_manager.linux.executor import (
    CommandExecutor, RealCommandExecutor, atomic_write_text_file, host_lock,
    installation_environment, protected_path, protected_text, verify_kernel_login,
)
from sftp_access_manager.linux.host import group_id
from sftp_access_manager.linux.login import PAM, SEUSERS, check_target, guard, local_targets, verify_stack
from sftp_access_manager.linux.sshd import checked
from sftp_access_manager.runtime.install_plan import ETC, Site

LOGIN_SHA256 = "1f62f87cb2f7ceaebff9a5bcdd0baaeb3518a94b2c54045f30355b6d998ce7fe"

RECORD = ETC + "/login-owned.json"


@dataclass(frozen=True)
class Review:
    digest: str
    commands: tuple[tuple[str, ...], ...]
    owned: frozenset[str]


def ownership() -> frozenset[str]:
    info = protected_path(RECORD, directory=False, missing=True)
    if info is None:
        return frozenset()
    value = json.loads(protected_text(RECORD))
    if (info.st_gid or info.st_mode & 0o7777 != 0o600 or not isinstance(value, list)
            or not all(isinstance(item, str) for item in value) or len(value) != len(set(value))):
        raise ValueError("Invalid login ownership receipt")
    return frozenset(value)


def review(executor: CommandExecutor, roots: tuple[HostRoot, ...], withdraw: bool) -> Review:
    if checked(executor, ("getenforce",)).strip() != "Enforcing":
        raise ValueError("Enforcing SELinux required")
    modules = checked(executor, ("semodule", "-lfull", "-m")).splitlines()
    login = [line.split() for line in modules if line.split()[1:2] == ["sftpm_login"]]
    if (login != [["400", "sftpm_login", "cil", "sha256:" + LOGIN_SHA256]]
            or "sftpm_login" not in checked(executor, ("semodule", "-l")).split()
            or "sftpm_session_t" in checked(executor, ("semanage", "permissive", "-l")).split()):
        raise ValueError("Expected reviewed enforcing login module")
    owned = ownership()
    if not owned <= {r.group for r in roots}:
        raise ValueError("Withdraw owned mappings before unregistering roots")
    mappings = protected_text(SEUSERS)
    configured = checked(executor, ("semanage", "login", "-l", "-n"))
    local = checked(executor, ("semanage", "login", "-l", "-n", "-C"))
    commands: list[tuple[str, ...]] = []
    identities: list[tuple[str, int, tuple[str, ...]]] = []
    for root in roots:
        verify_stack(root)
        gid, names = local_targets(root)
        if group_id(executor, root) != gid:
            raise ValueError("Group identity mismatch")
        identities.append((root.path, gid, names))
        login_name = "%" + root.group
        expected = login_name + ":sftpm_u:s0"
        entries = [line for line in mappings.splitlines() if line.strip().partition(":")[0] == login_name]
        rows = [line.split() for line in configured.splitlines() if line.split()[:1] == [login_name]]
        expected_row = [login_name, "sftpm_u", "s0", "*"]
        if (entries and entries != [expected]) or rows != ([expected_row] if entries else []):
            raise ValueError("Conflicting or inconsistent login mapping for " + root.group)
        if root.group in owned and (not entries or expected_row not in [line.split() for line in local.splitlines()]):
            raise ValueError("Owned login mapping changed")
        for name in names:
            check_target(root, name, mappings if entries else mappings + "\n" + expected)
            if entries:
                verify_kernel_login(name)
        if withdraw and root.group in owned:
            if names:
                raise ValueError("Cannot withdraw a populated login group")
            commands.append(("semanage", "login", "-N", "-d", login_name))
        elif not withdraw and not entries:
            commands.append(("semanage", "login", "-N", "-a", "-s", "sftpm_u", "-r", "s0", login_name))
    evidence = (withdraw, sorted(owned), identities, mappings, configured, local, protected_text(PAM),
                protected_text("/etc/passwd"), protected_text("/etc/group"), commands)
    return Review(sha256(json.dumps(evidence).encode()).hexdigest(), tuple(commands), owned)


def apply(executor: CommandExecutor, roots: tuple[HostRoot, ...], withdraw: bool, digest: str) -> None:
    plan = review(executor, roots, withdraw)
    if digest != plan.digest:
        raise ValueError("Stale login mapping plan")
    owned = set(plan.owned)
    for command in plan.commands:
        checked(executor, command)
        group = command[-1][1:]
        if withdraw:
            owned.remove(group)
        else:
            owned.add(group)
        atomic_write_text_file(RECORD, json.dumps(sorted(owned)) + "\n", mode=0o600)
    if review(executor, roots, withdraw).commands:
        raise RuntimeError("Login mapping readback failed")


def verify_site(executor: CommandExecutor) -> None:
    site = Site.model_validate_json(protected_text(ETC + "/site.json"))
    from sftp_access_manager.runtime.user_managers import require_qualified
    roots = host_roots(list(site.roots))
    require_qualified(executor, roots)
    if review(executor, roots, False).commands:
        raise ValueError("Missing managed login mappings")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--pam", action="store_true")
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--apply", metavar="DIGEST")
    parser.add_argument("--withdraw", action="store_true")
    args = parser.parse_args()
    if args.withdraw and (args.verify or args.pam):
        parser.error("Use --withdraw alone for a withdrawal preview")
    installation_environment()
    executor = RealCommandExecutor(enable_real_execution=True, host_environment=True,
                                   allowed_commands=frozenset({"getent", "getenforce", "semodule", "semanage"}),
                                   timeout_seconds=180)
    with host_lock():
        roots = host_roots(list(Site.model_validate_json(protected_text(ETC + "/site.json")).roots))
        if args.pam:
            for root in roots:
                print(*guard(root), sep="\n")
        elif args.apply is not None:
            apply(executor, roots, args.withdraw, args.apply)
            print("Login mapping changes verified")
        else:
            plan = review(executor, roots, args.withdraw)
            if args.verify and plan.commands:
                raise ValueError("Missing managed login mappings")
            for command in plan.commands:
                print(json.dumps(command))
            print("Changes", len(plan.commands))
            print("Login digest", plan.digest)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError) as exc:
        raise SystemExit("Login mapping review stopped: " + str(exc)) from None
