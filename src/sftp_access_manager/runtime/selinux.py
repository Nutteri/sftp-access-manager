"""Preview, apply, verify or withdraw operator-owned SELinux deployment rules."""
import argparse
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import sys

from sftp_access_manager.core.selinux_profile import MODULE
from sftp_access_manager.linux.executor import (
    CommandExecutor, RealCommandExecutor, atomic_write_text_file, host_lock, installation_environment,
    protected_path, protected_text,
)
from sftp_access_manager.linux.selinux_profile import COMMANDS, Inventory, Operation, inspect, restore_labels
from sftp_access_manager.linux.sshd import checked
from sftp_access_manager.runtime.install_plan import ETC, Site

RECORD = ETC + "/selinux-owned.json"


@dataclass(frozen=True)
class Plan:
    digest: str
    changes: tuple[Operation, ...]
    rollback: bool


def plan(state: Inventory, roots: tuple[str, ...], owned: frozenset[str], rollback: bool) -> Plan:
    names = {op.name for op in state.operations}
    if not owned <= names or not owned <= state.present:
        raise ValueError("Owned SELinux configuration changed. Review before continuing.")
    if rollback and MODULE in owned and "tcp/8000" in state.present - owned:
        raise ValueError("Module now has an independently managed port")
    changes = tuple(op for op in state.operations if op.name in (owned if rollback else names - state.present))
    payload = [roots, rollback, sorted(owned), sorted(state.present), state.evidence,
               [asdict(op) for op in state.operations]]
    digest = sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    return Plan(digest, changes[::-1] if rollback else changes, rollback)


def ownership() -> frozenset[str]:
    info = protected_path(RECORD, directory=False, missing=True)
    if info is None:
        return frozenset()
    if info.st_mode & 0o7777 != 0o600 or info.st_gid:
        raise PermissionError("Unsafe SELinux ownership receipt")
    values = json.loads(protected_text(RECORD))
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ValueError("Invalid ownership receipt")
    return frozenset(values)


def verify(executor: CommandExecutor, roots: tuple[str, ...]) -> None:
    review = plan(inspect(executor, roots), roots, ownership(), False)
    if review.changes:
        raise ValueError("Missing SELinux policy. Review the SELinux deployment plan.")


def apply(executor: CommandExecutor, roots: tuple[str, ...], digest: str, rollback: bool) -> None:
    owned = set(ownership())
    review = plan(inspect(executor, roots), roots, frozenset(owned), rollback)
    if digest != review.digest:
        raise ValueError("Stale SELinux plan")
    if rollback and review.changes and protected_path(ETC + "/installation.sha256", directory=False, missing=True):
        raise ValueError("Refusing to withdraw policy from an installed site")
    for op in review.changes:
        checked(executor, op.remove if rollback else op.install)
        if rollback:
            owned.remove(op.name)
        else:
            owned.add(op.name)
        atomic_write_text_file(RECORD, json.dumps(sorted(owned)) + "\n", mode=0o600)
        restore_labels(executor, op)
        print("Removed" if rollback else "Installed", op.name)
    current = inspect(executor, roots)
    if rollback:
        if any(op.name in current.present for op in review.changes):
            raise RuntimeError("Rollback verification failed")
    elif plan(current, roots, ownership(), False).changes:
        raise RuntimeError("Incomplete SELinux deployment")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--apply", metavar="DIGEST")
    parser.add_argument("--rollback", action="store_true")
    args = parser.parse_args()
    if args.rollback and args.verify:
        parser.error("Use --rollback alone to preview withdrawal")
    installation_environment()
    executor = RealCommandExecutor(enable_real_execution=True, allowed_commands=COMMANDS,
                                   host_environment=True, timeout_seconds=180)
    with host_lock():
        site = Site.model_validate_json(protected_text(ETC + "/site.json"))
        if args.verify:
            verify(executor, site.roots)
        elif args.apply is not None:
            apply(executor, site.roots, args.apply, args.rollback)
        else:
            state = inspect(executor, site.roots)
            review = plan(state, site.roots, ownership(), args.rollback)
            print("Verified existing rules", *sorted(state.present), sep="\n")
            for op in review.changes:
                print(json.dumps(op.remove if args.rollback else op.install), "restorecon", *op.paths)
            print("Changes", len(review.changes))
            print("SELinux digest", review.digest)
            return
        print("SELinux rollback verified" if args.rollback else "SELinux deployment verified")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("SELinux deployment stopped", str(exc), file=sys.stderr)
        raise SystemExit(1) from None
