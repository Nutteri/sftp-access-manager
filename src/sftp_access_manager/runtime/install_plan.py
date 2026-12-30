"""Deterministic clean-install plan. No secret values in configuration or output."""
from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv4Network
import json
import re
from typing import Self

from pydantic import Field, model_validator

from sftp_access_manager.core.host_layout import host_roots
from sftp_access_manager.runtime.profiles import ApiProfile, DatabaseProfile, WorkerProfile
from sftp_access_manager.runtime.scheduler import Schedule

ETC = "/etc/sftp-manager"
WEB = "/var/www/sftp-manager"
DEPLOY = "/opt/sftp-manager/release/deploy"
DIST = "/opt/sftp-manager/release/frontend/dist"
NGINX = "/etc/nginx/conf.d/sftp-manager.conf"
UNITS = ("api.service", "worker.service", "host.service", "host.timer", "scheduler.service", "scheduler.timer")
DEFINITIONS = ("sysusers.d/sftp-manager.conf", "tmpfiles.d/sftp-manager.conf")
SERVICES = ("api", "worker", "scheduler", "host")


class Site(DatabaseProfile):
    database_admin: str = Field(pattern=r"^[a-z_][a-z0-9_]{0,62}$")
    management_host: str = Field(pattern=r"^[a-z0-9][a-z0-9.-]{0,252}$")
    management_ipv4_cidrs: tuple[str, ...] = Field(default=(), max_length=128)
    portal_host: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$")
    portal_port: int = Field(default=22, ge=1, le=65535)
    roots: tuple[str, ...]
    worker_root: str

    @model_validator(mode="after")
    def check_site(self) -> Self:
        networks: list[IPv4Network] = []
        for value in self.management_ipv4_cidrs:
            network = IPv4Network(value, strict=True)
            if (str(network) != value or network.prefixlen == 0
                    or any(network.overlaps(IPv4Network(block)) for block in
                           ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"))
                    or any(network.overlaps(other) for other in networks)):
                raise ValueError("Expected distinct canonical management IPv4 networks")
            networks.append(network)
        host_roots(list(self.roots))
        if self.worker_root not in self.roots or self.database_admin.startswith("sftpm_"):
            raise ValueError("Select a registered worker root and separate deployment login")
        for host in (self.management_host, self.portal_host, self.database_host):
            if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
                   for label in host.split(".")):
                raise ValueError("Expected DNS names")
        return self


@dataclass(frozen=True)
class Artifact:
    content: str
    mode: int = 0o644


def profiles(site: Site, fingerprints: tuple[str, ...]) -> dict[str, Artifact]:
    database = site.model_dump(include=set(DatabaseProfile.model_fields))
    worker = WorkerProfile(**database, managed_root=site.worker_root, managed_host=True)
    values = {
        "api": ApiProfile(**database, public_origin="https://" + site.management_host,
                          portal_host=site.portal_host, portal_port=site.portal_port,
                          enable_real_inventory=True, host_fingerprints=fingerprints),
        "worker": worker, "host": worker,
        "scheduler": Schedule(**database, managed_root=site.worker_root),
    }
    return {f"{ETC}/{role}/profile.json": Artifact(profile.model_dump_json(indent=2, exclude={"enforce_expiry"}) + "\n", 0o600)
            for role, profile in values.items()}


def artifacts(site: Site, templates: Mapping[str, str], frontend: Mapping[str, str],
              fingerprints: tuple[str, ...]) -> dict[str, Artifact]:
    result = profiles(site, fingerprints)
    for name in DEFINITIONS:
        result["/etc/" + name] = Artifact(templates[name])
    for unit in UNITS:
        name = "sftp-manager-" + unit
        result["/etc/systemd/system/" + name] = Artifact(templates["systemd/" + name])
    proxy = templates["manager.conf"]
    marker = "    # SFTPM_MANAGEMENT_IPV4"
    if (proxy.count("server_name manager.example.test;") != 1 or proxy.count(marker) != 1
            or proxy.count("if ($sftpm_peer_allowed = 0) { return 403; }") != 1
            or proxy.count("if ($host != manager.example.test) { return 403; }") != 1):
        raise ValueError("Unexpected proxy template")
    allowed = "\n".join(f"    {network} 1;" for network in site.management_ipv4_cidrs)
    result[NGINX] = Artifact(proxy.replace("manager.example.test", site.management_host)
                             .replace(marker, allowed))
    index = frontend["index.html"]
    refs = re.findall(r'(?:src|href)="(/assets/[^"]+)"', index)
    if not refs or any(ref[1:] not in frontend for ref in refs):
        raise ValueError("Incomplete frontend build")
    for name, content in frontend.items():
        if name != "index.html" and not re.fullmatch(r"assets/[A-Za-z0-9_-]+\.(?:css|js)", name):
            raise ValueError("Unexpected frontend asset")
        result[WEB + "/" + name] = Artifact(content)
    return result


def revision(site: Site, files: Mapping[str, Artifact], inputs: Mapping[str, str]) -> str:
    payload = [site.model_dump(), {k: (v.mode, v.content) for k, v in files.items()}, dict(inputs)]
    return sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
