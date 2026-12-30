"""Collect one read-only SELinux acceptance report for a completed UTC window."""
import argparse
from datetime import UTC, datetime
import json

from sftp_access_manager.core.host_layout import host_roots
from sftp_access_manager.linux.executor import (
    CommandExecutor, RealCommandExecutor, installation_environment, protected_text,
)
from sftp_access_manager.linux.runtime_labels import verify_root
from sftp_access_manager.linux.selinux_audit import audit_window
from sftp_access_manager.linux.selinux_profile import COMMANDS
from sftp_access_manager.runtime.install_plan import ETC, Site
from sftp_access_manager.runtime.selinux import verify


def window(start: str, end: str, now: datetime) -> tuple[int, int]:
    first, last = (int(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp())
                   for value in (start, end))
    if not 0 < last - first <= 3600 or last > now.timestamp() - 5:
        raise ValueError("Expected a completed window up to one hour")
    return first, last


def collect(executor: CommandExecutor, start: int, end: int, report: dict[str, object]) -> bool:
    report["stage"] = "policy"
    site = Site.model_validate_json(protected_text(ETC + "/site.json"))
    verify(executor, site.roots)
    report["stage"] = "root_labels"
    for root in host_roots(list(site.roots)):
        verify_root(executor, root, keys=True)
    report["roots_verified"] = len(site.roots)
    report["stage"] = "audit"
    counts = audit_window(executor, start, end)
    report.update(counts)
    report["stage"] = "complete"
    return not (counts["selinux_alerts"] or counts["interruptions"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", required=True)
    parser.add_argument("--end", required=True)
    args = parser.parse_args()
    now = datetime.now(UTC)
    report: dict[str, object] = {"collected": now.isoformat(), "stage": "window", "passed": False}
    try:
        first, last = window(args.start, args.end, now)
        report.update(start=args.start, end=args.end)
        installation_environment()
        executor = RealCommandExecutor(enable_real_execution=True, host_environment=True,
                                       allowed_commands=(COMMANDS - {"restorecon"}) | {"auditctl"},
                                       timeout_seconds=90)
        report["passed"] = collect(executor, first, last, report)
    except Exception as exc:
        report["error"] = type(exc).__name__
    print(json.dumps(report, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
