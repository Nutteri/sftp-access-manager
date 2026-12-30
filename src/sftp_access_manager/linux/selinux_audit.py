"""Summarize a short lab window without exposing raw host audit data."""
from collections.abc import Iterable
import re

from sftp_access_manager.linux.executor import CommandExecutor, local_audit_records
from sftp_access_manager.linux.sshd import checked

HEADER = re.compile(rb"^(?:node=\S+ )?type=(\S+) msg=audit\((\d+)\.\d+:\d+\):")
ALERTS = {b"AVC", b"USER_AVC", b"SELINUX_ERR", b"USER_SELINUX_ERR"}
INTERRUPTIONS = {b"DAEMON_START", b"DAEMON_END", b"DAEMON_ABORT", b"SYSTEM_BOOT",
                 b"SYSTEM_SHUTDOWN", b"MAC_STATUS", b"MAC_POLICY_LOAD"}


def summarize(records: Iterable[bytes], start: int, end: int) -> dict[str, int]:
    before = after = False
    counts = {"records": 0, "selinux_alerts": 0, "nnp_transition": 0, "interruptions": 0}
    for line in records:
        match = HEADER.match(line)
        if not match:
            raise ValueError("Unrecognized audit format")
        kind, stamp = match.groups()
        second = int(stamp)
        if second < start:
            before = True
        elif second > end:
            after = True
        else:
            counts["records"] += 1
            if kind in ALERTS:
                counts["selinux_alerts"] += 1
                counts["nnp_transition"] += int(b"nnp_transition" in line)
            if kind in INTERRUPTIONS:
                counts["interruptions"] += 1
    if not before or not after or not counts["records"]:
        raise ValueError("Insufficient audit coverage")
    return counts


def audit_window(executor: CommandExecutor, start: int, end: int) -> dict[str, int]:
    status = checked(executor, ("auditctl", "-s"))
    fields = dict(line.split()[:2] for line in status.splitlines() if len(line.split()) >= 2)
    if (fields.get("enabled") not in {"1", "2"} or int(fields.get("pid", "0")) <= 0
            or fields.get("lost") != "0" or fields.get("backlog") != "0"):
        raise RuntimeError("Audit collection is unhealthy")
    return summarize(local_audit_records(start), start, end)
