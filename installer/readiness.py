"""Read-only checks. No package metadata refresh or filesystem probes that write."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import platform
import re
import shutil

from installer.linux.executor import BASE, ETC, STATE, Stop, available, command, protected
from installer.site import Site

PACKAGES = tuple("""python3.12 python3.12-pip nginx openssh-server openssh-clients acl
shadow-utils passwd policycoreutils-python-utils checkpolicy openssl util-linux
postgresql postgresql-server iproute""".split())
DATA = Path("/var/lib/pgsql/data")
MAIN = Path("/etc/ssh/sshd_config")
PAM = Path("/etc/pam.d/sshd")
INCLUDE = Path("/etc/ssh/sftp-manager.conf")
DIRECTIVE = "Include " + str(INCLUDE)


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str


def missing() -> list[str]:
    return [name for name in PACKAGES if command("rpm", "-q", "--qf", "%{NAME}", name,
                                                 accepted=(0, 1)) != name]


def ssh_layout(content: str) -> bool:
    lines = [line.partition("#")[0].strip() for line in content.splitlines()]
    active = [line for line in lines if line]
    if (not active or any(re.match(r"(?i)^match\b", line) for line in active)
            or sum(bool(re.match(r"(?i)^subsystem\s+sftp\s", line)) for line in active) != 1):
        raise Stop("Review Match context and SFTP subsystem in sshd_config")
    mentions = [v for v in active if str(INCLUDE) in v]
    if mentions and (mentions != [DIRECTIVE] or active[-1] != DIRECTIVE):
        raise Stop("Expected one terminal managed SSH include")
    return bool(mentions)


def roots(site: Site) -> None:
    for root in site.roots:
        path = Path(root)
        if path.exists() or path.is_symlink():
            raise Stop("Existing customer path, refusing adoption: " + root)
        parent = next(p for p in path.parents if p.exists())
        protected(parent, directory=True)
        if path.resolve() != path or parent == Path("/"):
            raise Stop("Prepare a secure /srv or /sftp parent")
        fs = command("findmnt", "-n", "-o", "FSTYPE,OPTIONS", "-T", str(parent)).split()
        if len(fs) != 2 or fs[0] not in ("xfs", "ext4") or {"ro", "noacl", "noseclabel"} & set(fs[1].split(",")):
            raise Stop("Use writable local XFS or ext4 with ACLs and security labels")


def checks(site: Site | None, fresh: bool = True) -> list[Check]:
    results: list[Check] = []

    def result(label: str, ok: bool, detail: str, warn: bool = False) -> None:
        results.append(Check(label, "PASS" if ok else ("WARN" if warn else "FAIL"), detail))

    osinfo = Path("/usr/lib/os-release").read_text()
    supported = all(re.search(pattern, osinfo, re.M) for pattern in
                    (r'^ID="?rocky"?$', r'^VERSION_ID="?9\.9"?$'))
    result("Platform", supported and platform.machine() == "x86_64", platform.release())
    if not supported:
        return results
    result("System manager", Path("/run/systemd/system").is_dir(), "systemd")
    result("SELinux", command("getenforce") == "Enforcing"
           and "targeted" in command("sestatus"), "Targeted policy must be enforcing")
    result("Clock", command("timedatectl", "show", "-p", "NTPSynchronized", "--value") == "yes",
           "Synchronize before issuing certificates")
    for path in ("/opt", "/var"):
        space = shutil.disk_usage(path).free // (1024**2)
        result("Storage " + path, space >= 2048, str(space) + " MiB free, review capacity", True)
    mem = int(Path("/proc/meminfo").read_text().splitlines()[0].split()[1]) // 1024
    result("Memory", mem >= 1800, str(mem) + " MiB, review workload", True)
    absent = missing()
    results.append(Check("Packages", "MISSING" if absent else "PASS", ", ".join(absent) or "Prerequisites installed"))
    result("TLS client", available("curl"), "curl with TLS 1.3")
    result("SSH server", available("sshd") and command("systemctl", "is-active", "sshd",
           accepted=(0, 3, 4)) == "active", "Working administrative SSH required")
    if available("sshd"):
        command("sshd", "-t")
        config = command("sshd", "-T").splitlines()
        result("SSH policy", all(x in config for x in ("usepam yes", "strictmodes yes", "port 22")),
               "UsePAM and StrictModes required, port 22")
        if fresh:
            protected(MAIN)
            protected(PAM)
            ssh_layout(MAIN.read_text())
    if "postgresql-server" not in absent:
        result("Database version", command("rpm", "-q", "--qf", "%{VERSION}", "postgresql-server").startswith("16."),
               "PostgreSQL 16 required")
    if fresh:
        for service in ("nginx", "postgresql"):
            status = command("systemctl", "is-active", service, accepted=(0, 3, 4))
            result(service, status in ("inactive", "unknown"), "Require a dedicated, inactive service")
        for path in (BASE, ETC, STATE, INCLUDE, Path("/var/www/sftp-manager"),
                     Path("/etc/nginx/conf.d/sftp-manager.conf"), Path("/var/lib/sftp-manager")):
            result(str(path), not path.exists() and not path.is_symlink(), "Must be unused")
        result("PostgreSQL data", not DATA.is_symlink() and (not DATA.exists() or not any(DATA.iterdir())),
               "Existing clusters cannot be initialized")
        listeners = command("ss", "-H", "-ltn")
        for port in (443, 8000, 5432):
            result("TCP " + str(port), not any(row.split()[3].endswith(":" + str(port))
                   for row in listeners.splitlines()), "Must be available")
        for kind in ("passwd", "group"):
            entries = command("getent", kind).splitlines()
            result("Reserved " + kind, not any(e.startswith(("sftpm-", "sftp_")) for e in entries),
                   "Resolve existing managed identities")
        if site:
            roots(site)
            result("Customer paths", True, "Unused, protected local parents")
    for boolean in ("httpd_can_network_connect", "httpd_can_network_relay"):
        result(boolean, command("getsebool", boolean).endswith(" --> off"), "Require narrow nginx policy")
    result("Security notices", False, "Review dnf security updates separately before admission", True)
    return results


def install_packages() -> None:
    absent = missing()
    if "postgresql-server" in absent:
        command("dnf", "-y", "module", "enable", "postgresql:16", timeout=600)
    if absent:
        command("dnf", "-y", "install", *absent, timeout=1200)
    if missing() or not command("rpm", "-q", "--qf", "%{VERSION}", "postgresql-server").startswith("16."):
        raise Stop("PostgreSQL 16 or prerequisites unavailable")
