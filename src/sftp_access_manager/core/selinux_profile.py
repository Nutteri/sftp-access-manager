"""Closed SELinux deployment profile for the Rocky/RHEL packaged services."""
from dataclasses import dataclass
from pathlib import PurePosixPath

from sftp_access_manager.core.host_layout import host_roots

MODULE = "sftpm_api"
MODULE_SHA = "5dfb1b6be4a90e8a4aac7d0c6343d52605871865c84fe921dffd6ad0d3d5d57a"
PORT_TYPE = "sftpm_api_port_t"
KEYS = "/var/lib/sftp-manager/keys"
WEB = "/var/www/sftp-manager"


@dataclass(frozen=True)
class Mapping:
    expression: str
    label: str
    probes: tuple[str, ...]
    paths: tuple[str, ...] = ()


def mappings(paths: tuple[str, ...], local: set[str]) -> tuple[Mapping, ...]:
    roots = host_roots(sorted(paths))
    certs = ("/etc/sftp-manager/fullchain.pem", "/etc/sftp-manager/private.pem")
    rules = [
        Mapping(r"/etc/sftp-manager/(fullchain|private)\.pem", "cert_t", certs, certs),
        Mapping(KEYS + "(/.*)?", "ssh_home_t",
                (KEYS, *(r.key_file("probe") for r in roots)), (KEYS, *(r.keys for r in roots))),
    ]
    parents = {str(PurePosixPath(r.path).parent) for r in roots}
    for parent in sorted(parents):
        if parent in {"/srv/sftp", "/sftp"}:
            rules.append(Mapping(parent, "home_root_t", (parent,), (parent,)))
        members = tuple(r.path for r in roots if str(PurePosixPath(r.path).parent) == parent)
        # Recognize existing grouped site rules only when their alternatives match exactly.
        prefix = members[0]
        while not all(path.startswith(prefix) for path in members):
            prefix = prefix[:-1]
        grouped = prefix + "(" + "|".join(path[len(prefix):] for path in members) + ")"
        for suffix, label in (("", "user_home_dir_t"), ("/.+", "user_home_t")):
            combined = len(members) > 1 and grouped + suffix in local
            for expression in (grouped,) if combined else members:
                targets = members if combined else (expression,)
                probes = tuple(p + "/sftpm-probe/item" for p in targets) if suffix else targets
                rules.append(Mapping(expression + suffix, label, probes, () if suffix else targets))
    return tuple(rules)
