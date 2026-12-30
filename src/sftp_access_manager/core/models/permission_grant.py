"""Permission grant domain model."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Permission(StrEnum):
    """Application-level folder permissions."""

    READ = "read"
    WRITE = "write"
    MANAGE = "manage"


@dataclass(frozen=True, slots=True)
class PermissionGrant:
    """Desired role permission on a managed folder."""

    id: str
    role_id: str
    folder_id: str
    permission: Permission
    recursive: bool = False

