"""Deterministic host layout shared by inventory, provisioning and OpenSSH."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath
import re

from sftp_access_manager.core.validators import validate_linux_username, validate_managed_root


@dataclass(frozen=True)
class HostRoot:
    path: str

    def __post_init__(self) -> None:
        if (not re.fullmatch(r"/(?:srv|sftp)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+", self.path)
                or str(validate_managed_root(self.path)) != self.path):
            raise ValueError("Host roots must be canonical paths beneath /srv or /sftp")

    @property
    def group(self) -> str:
        return "sftpm-" + sha256(self.path.encode()).hexdigest()[:20]

    @property
    def keys(self) -> str:
        return "/var/lib/sftp-manager/keys/" + self.group

    def key_file(self, username: str) -> str:
        return f"{self.keys}/{validate_linux_username(username)}/.ssh/authorized_keys"


def host_roots(paths: list[str]) -> tuple[HostRoot, ...]:
    roots = tuple(HostRoot(path) for path in sorted(paths))
    if not roots or len({root.group for root in roots}) != len(roots):
        raise ValueError("Expected distinct registered customer roots")
    for root in roots:
        if any(PurePosixPath(other.path) in PurePosixPath(root.path).parents for other in roots):
            raise ValueError("Nested chroots are forbidden")
    return roots
