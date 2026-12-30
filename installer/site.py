"""Non-secret inputs for a dedicated local PostgreSQL 16 installation."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from ipaddress import IPv4Network
import json
from pathlib import Path
import re
from typing import Callable

from installer.linux.executor import Stop, protected

VERSION = "1.0.0-rc2"
APP = "0.2.0rc11"
ARCHIVES = {
    "65d8ecee065bbe60e360a006252d34d5a9b203dc8deadcd527a8cd07f6a0a272": "frozen",
    "0f38309a33ee663d9f676999124057430d31cb806e53cc5dde5c68d30f75406c": "distribution",
}
TEMP_ROLE = "deployment_admin"
CAPABILITIES = tuple("""authorized_keys_sync authorized_keys_remove acl_modify_access acl_modify_default
acl_remove_access acl_remove_default filesystem_create_directory group_create group_membership_modify
group_membership_remove user_create user_disable user_enable user_suspend user_delete""".split())


@dataclass(frozen=True)
class Site:
    management_host: str
    portal_host: str
    roots: tuple[str, ...]
    management_ipv4_cidrs: tuple[str, ...] = ()
    database_name: str = "sftp_access_manager"
    https: str = "existing"
    database_tls: str = "generate"

    def __post_init__(self) -> None:
        for host in (self.management_host, self.portal_host):
            if (not isinstance(host, str) or len(host) > 253
                    or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                           for label in host.split("."))):
                raise Stop("Use lowercase DNS names")
        if self.management_host.replace(".", "").isdigit():
            raise Stop("Management requires a DNS name")
        if (not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", self.database_name)
                or self.database_name in {"template0", "template1", "postgres", "all", "sameuser",
                                          "samerole", "samegroup", "replication"}):
            raise Stop("Invalid database name")
        if self.https not in ("generate", "existing") or self.database_tls not in ("generate", "existing"):
            raise Stop("Certificate mode must be generate or existing")
        if not self.roots or len(set(self.roots)) != len(self.roots):
            raise Stop("Supply distinct customer roots")
        for root in self.roots:
            if (not re.fullmatch(r"/(?:srv|sftp)/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+", root)
                    or any(other.startswith(root + "/") for other in self.roots)):
                raise Stop("Expected disjoint canonical jail paths below /srv or /sftp")
        blocked = [IPv4Network(n) for n in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3")]
        if len(self.management_ipv4_cidrs) > 128:
            raise Stop("Too many networks")
        for value in self.management_ipv4_cidrs:
            network = IPv4Network(value, strict=True)
            if str(network) != value or any(network.overlaps(other) for other in blocked):
                raise Stop("Use canonical non-overlapping IPv4 networks")
            blocked.append(network)

    def runtime(self) -> str:
        data = asdict(self)
        del data["https"], data["database_tls"]
        data.update(worker_root=self.roots[0], database_host="127.0.0.1",
                    database_admin=TEMP_ROLE, database_port=5432, portal_port=22)
        return json.dumps(data, sort_keys=True, indent=2) + "\n"

    def encode(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)


def unique(items: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(items)
    if len(result) != len(items):
        raise Stop("Duplicate configuration field")
    return result


def decode(raw: str) -> Site:
    data = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(data, dict) or set(data) - set(Site.__dataclass_fields__):
        raise Stop("Only the documented non-secret site fields are accepted")
    for key in ("roots", "management_ipv4_cidrs"):
        values = data.get(key, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise Stop("Expected a list of strings")
        data[key] = tuple(values)
    return Site(**data)


def load(path: Path) -> Site:
    protected(path)
    return decode(path.read_text())


def wizard(ask: Callable[[str], str] = input) -> Site:
    host = ask("Management DNS name: ").strip()
    portal = ask("SFTP hostname or address: ").strip()
    networks = ask("Approved IPv4 CIDRs separated by commas [loopback only]: ")
    database = ask("Local PostgreSQL database [sftp_access_manager]: ").strip()
    roots = [ask("Primary SFTP root: ").strip()]
    while True:
        other = ask("Additional SFTP root [finish]: ").strip()
        if not other:
            break
        roots.append(other)
    https = ask("HTTPS certificates [existing] or generate: ").strip() or "existing"
    pg = ask("Database certificates [generate] or existing: ").strip() or "generate"
    return Site(host, portal, tuple(roots), tuple(v.strip() for v in networks.split(",") if v.strip()),
                database or "sftp_access_manager", https, pg)
