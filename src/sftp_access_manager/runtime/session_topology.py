"""Read-only admission checks for the supported systemd/OpenSSH host layout."""
import argparse
import re

from sftp_access_manager.linux.executor import (
    CommandExecutor, RealCommandExecutor, installation_environment, protected_text,
    verify_session_visibility, verify_sshd_process,
)
from sftp_access_manager.linux.sshd import checked

COMMANDS = frozenset({"systemctl", "loginctl", "ss"})


def properties(output: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key in result:
            raise ValueError("Invalid systemd response")
        result[key] = value
    return result


def listener_pid(executor: CommandExecutor, lab: bool) -> int:
    unit = "sftpm-s532-sshd.service" if lab else "sshd.service"
    props = properties(checked(executor, ("systemctl", "show", unit, "-p",
                                          "MainPID,ActiveState,ControlGroup,TriggeredBy")))
    pid = int(props["MainPID"])
    scope = "/system.slice/" + unit
    if (pid <= 1 or props["ActiveState"] != "active" or props["TriggeredBy"]
            or props["ControlGroup"] != scope
            or str(pid) not in protected_text("/sys/fs/cgroup" + scope + "/cgroup.procs").splitlines()):
        raise ValueError("Unsupported SSH service layout")
    verify_sshd_process(pid)
    return pid


def verify_listeners(output: str, pid: int) -> None:
    found = False
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] != "LISTEN":
            raise ValueError("Unexpected listener inventory")
        port = fields[3].rsplit(":", 1)[-1]
        if port != "22" and '"sshd' not in line:
            continue
        if (port != "22" or re.findall(r'pid=(\d+)', line) != [str(pid)]
                or f'("sshd",pid={pid},' not in line):
            raise ValueError("Unexpected SSH listener or socket owner")
        found = True
    if not found:
        raise ValueError("Missing SSH listener")


def verify_topology(executor: CommandExecutor, *, lab: bool = False) -> None:
    verify_session_visibility()
    if "pids" not in protected_text("/sys/fs/cgroup/cgroup.controllers").split():
        raise ValueError("Expected unified cgroup v2 with the PID controller")
    if checked(executor, ("systemctl", "is-active", "systemd-logind.service")).strip() != "active":
        raise ValueError("logind unavailable")
    pid = listener_pid(executor, lab)
    verify_listeners(checked(executor, ("ss", "-H", "-ltnp")), pid)
    if listener_pid(executor, lab) != pid:
        raise ValueError("SSH restarted during inspection")


def logind_scopes(executor: CommandExecutor, uid: int) -> set[str]:
    scopes: set[str] = set()
    rows = checked(executor, ("loginctl", "list-sessions", "--no-legend", "--no-pager"))
    for row in rows.splitlines():
        fields = row.split()
        if len(fields) < 3 or not fields[1].isdecimal():
            raise ValueError("Unexpected logind inventory")
        if int(fields[1]) != uid:
            continue
        sid = fields[0]
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]*", sid):
            raise ValueError("Unexpected session name")
        props = properties(checked(executor, ("loginctl", "show-session", sid, "-p",
                                              "User", "-p", "Service", "-p", "Scope", "-p", "Leader",
                                              "-p", "Class", "-p", "State")))
        scope = f"/user.slice/user-{uid}.slice/session-{sid}.scope"
        if (props["User"] != str(uid) or props["Class"] != "user" or props["Service"] != "sshd"
                or props["Scope"] != f"session-{sid}.scope" or props["State"] not in {"active", "online"}
                or scope in scopes or int(props["Leader"]) <= 1
                or props["Leader"] not in protected_text("/sys/fs/cgroup" + scope + "/cgroup.procs").splitlines()):
            raise ValueError("Unverified logind session")
        scopes.add(scope)
    return scopes


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab", action="store_true", help="Run inside the private listener network namespace")
    args = parser.parse_args()
    installation_environment()
    executor = RealCommandExecutor(enable_real_execution=True, host_environment=True, allowed_commands=COMMANDS)
    verify_topology(executor, lab=args.lab)
    print("SSH listener and host session topology verified")


if __name__ == "__main__":
    main()
