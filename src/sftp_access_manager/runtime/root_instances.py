"""Literal systemd instances for registered customer roots."""
from sftp_access_manager.core.host_layout import HostRoot, host_roots
from sftp_access_manager.runtime.install_plan import ETC, Site

PREFIX = "/etc/systemd/system/sftp-manager-"
SERVICES = ("worker", "host", "scheduler")


def secondary(site: Site) -> tuple[HostRoot, ...]:
    return tuple(root for root in host_roots(list(site.roots)) if root.path != site.worker_root)


def paths(root: HostRoot) -> tuple[str, ...]:
    return (*(ETC + "/" + role + "/" + root.group + ".json" for role in SERVICES),
            *(PREFIX + role + "@" + root.group + ".service" for role in SERVICES),
            *(PREFIX + role + "@" + root.group + ".timer" for role in SERVICES[1:]))


def sandbox(role: str, root: HostRoot, roots: tuple[HostRoot, ...], writable: bool) -> str:
    if root not in roots or role not in SERVICES:
        raise ValueError("Invalid execution scope")
    lines = ["InaccessiblePaths=" + peer.path + " " + peer.keys for peer in roots if peer != root]
    if role == "host" and len(roots) > 1:
        lines.extend(["ReadWritePaths=", "ReadWritePaths=/etc " + root.keys])
    if role == "worker" and writable:
        lines.extend(["ReadWritePaths=" + root.path, "Environment=SFTPM_WRITABLE_ROOT=" + root.path])
    return "".join("\n" + line + "\n" for line in lines)


def service(role: str, root: HostRoot, base: str, override: str) -> str:
    prefix = "LoadCredential=profile.json:" + ETC + "/" + role + "/"
    if role not in SERVICES or base.count(prefix + "profile.json") != 1:
        raise ValueError("Unexpected service template")
    return base.replace(prefix + "profile.json", prefix + root.group + ".json") + "\n" + override
