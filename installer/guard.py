"""Independent recovery of the two supervised authentication changes."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Callable

from installer.linux.executor import STATE, Stop, command, finish_guard, lock, protected, save
from installer.readiness import DIRECTIVE, INCLUDE, MAIN, PAM, ssh_layout

TARGET = {"ssh": INCLUDE, "pam": PAM}


def approve(word: str) -> None:
    if input("Type " + word + " to proceed: ") != word:
        raise Stop("Operator stopped this stage")


def ssh_parent() -> None:
    protected(MAIN)
    if INCLUDE.exists() or INCLUDE.is_symlink():
        raise Stop("Unexpected SSH include")
    original = MAIN.read_text()
    save(STATE / "sshd.original", original)
    if not ssh_layout(original):
        candidate = original.rstrip() + "\n" + DIRECTIVE + "\n"
        save(STATE / "sshd.candidate", candidate)
        command("sshd", "-t", "-f", str(STATE / "sshd.candidate"))
        save(MAIN, candidate, MAIN.stat().st_mode & 0o777, replace=True)
        command("restorecon", str(MAIN))
    command("sshd", "-t")


def sessions(user: str) -> set[str]:
    rows = command("loginctl", "list-sessions", "--no-legend", "--no-pager")
    result = set()
    for row in rows.splitlines():
        fields = row.split()
        if len(fields) >= 3 and fields[2] == user and re.fullmatch(r"[a-z0-9]+", fields[0]):
            sid = fields[0]
            info = command("loginctl", "show-session", sid, "-p", "Service", "-p", "State").splitlines()
            if "Service=sshd" in info and ("State=active" in info or "State=online" in info):
                result.add(sid)
    return result


def rollback(kind: str) -> None:
    path = TARGET[kind]
    with lock("recovery.lock"):
        marker = STATE / (kind + ".armed")
        if not marker.exists():
            return
        protected(marker)
        if path.exists():
            protected(path)
            old = (STATE / (kind + ".original")).read_bytes()
            if path.read_bytes() not in (old, marker.read_bytes()):
                raise Stop("Unrecognized authentication change. Use the console.")
            save(path, old, path.stat().st_mode & 0o777, replace=True)
            command("restorecon", str(path))
        command("sshd", "-t")
        command("systemctl", "reload", "sshd")
        finish_guard(marker, STATE / (kind + ".restored"))


def guarded(kind: str, expected: str, apply: Callable[[], None]) -> None:
    path = TARGET[kind]
    marker = STATE / (kind + ".armed")
    unit = "sftpm-recover-" + kind
    user = input("Existing SSH administrator username for fresh login proof: ").strip()
    if not re.fullmatch("[a-z_][a-z0-9_-]{0,31}", user) or user.startswith(("sftpm-", "sftp_")):
        raise Stop("Invalid administrator")
    command("getent", "passwd", user)
    if kind == "ssh" and (path.exists() or path.is_symlink()):
        raise Stop("Expected a new SSH include")
    if kind == "pam":
        protected(path)
    save(STATE / (kind + ".original"), path.read_bytes() if path.exists() else b"")
    save(marker, expected)
    command("systemd-run", "--unit=" + unit, "--on-active=10min", "--timer-property=AccuracySec=1s",
            "/usr/bin/python3", "-IB", str(Path(__file__).with_name("main.py")), "--recover", kind)
    command("systemctl", "is-active", "--quiet", unit + ".timer")
    print("Recovery armed for ten minutes. Keep this session and the independent console open.", flush=True)
    try:
        apply()
        command("sshd", "-t")
        before = sessions(user)
        print("Open another SSH session now, prove administrator access and keep it open.")
        approve("LOGIN")
        if not sessions(user) - before:
            raise Stop("No fresh administrator session detected")
        with lock("recovery.lock"):
            command("systemctl", "is-active", "--quiet", unit + ".timer")
            protected(path)
            if marker.read_text() != expected or path.read_text() != expected:
                raise Stop("Authentication files differ from the approved plan")
            finish_guard(marker, STATE / (kind + ".confirmed"))
        command("systemctl", "stop", unit + ".timer")
    except BaseException:
        rollback(kind)
        raise
