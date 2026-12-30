"""Root-only emergency cutoff while normal enforcement is unavailable."""
import argparse
import hashlib
import json
import re
import sys

from sftp_access_manager.linux.deprovision import _check_identity
from sftp_access_manager.linux.executor import (
    RealCommandExecutor, disconnect_sftp_sessions, host_lock, protected_text,
)
from sftp_access_manager.runtime.session_reaper import parse_request, resolve


def contain(root: str, username: str, uid: int, incident: str,
            apply: str | None = None) -> dict[str, object]:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", incident):
        raise ValueError("Invalid incident")
    executor = RealCommandExecutor(enable_real_execution=True, host_environment=True,
                                   allowed_commands=frozenset({"getent", "logger", "usermod"}))
    with host_lock():
        jail, name = parse_request(json.dumps(dict(root=root, username=username)),
                                   protected_text("/etc/sftp-manager/site.json"))
        target = resolve(jail, name)
        if target.uid != uid:
            raise ValueError("Unexpected UID")

        def observe() -> int | None:
            if resolve(jail, name) != target or not _check_identity(executor, name, uid):
                raise ValueError("Identity changed")
            return executor.account_expiry_days(name)

        previous = observe()
        plan: dict[str, object] = dict(root=jail.path, username=name, uid=uid, gid=target.gid,
                                      incident=incident, previous_expiry_days=previous,
                                      impact="Expire account and disconnect ALL sessions for ALL keys")
        digest = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
        if apply is None:
            return dict(plan, status="preview", confirmation=digest)
        if apply != digest:
            raise ValueError("Preview mismatch")

        def audit(status: str) -> None:
            executor.run(("logger", "--socket-errors=on", "-t", "sftp-manager-containment",
                          "--", json.dumps(dict(plan, status=status, confirmation=digest))))

        audit("requested")
        phase = "expiry_unconfirmed"
        try:
            if observe() != previous:
                raise ValueError("Expiry changed")
            if previous != 1:
                executor.run(("usermod", "--expiredate", "1970-01-02", "--", name))
            if observe() != 1:
                raise RuntimeError("Expiry unconfirmed")
            phase = "sessions_unconfirmed"
            disconnect_sftp_sessions(jail, name, uid)
            phase = "final_expiry_unconfirmed"
            if observe() != 1:
                raise RuntimeError("Expiry changed")
        except Exception:
            audit(phase)
            raise
        audit("host_actions_complete")
        return dict(plan, status="host_actions_complete", independent_verification_required=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("root", "username", "incident"):
        parser.add_argument("--" + field, required=True)
    parser.add_argument("--uid", type=int, required=True)
    parser.add_argument("--apply", help="Confirmation digest from a fresh preview")
    try:
        print(json.dumps(contain(**vars(parser.parse_args()))))
    except Exception as exc:
        print(f"Cutoff unconfirmed ({type(exc).__name__}). Check host journal and escalate.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
