"""Database model enum types."""

from __future__ import annotations

from enum import StrEnum


class DbPermission(StrEnum):
    """Stored folder permission values."""

    READ = "read"
    WRITE = "write"
    MANAGE = "manage"


class DbPrincipalType(StrEnum):
    """Stored administrative RBAC principal types."""

    SUPERUSER = "superuser"
    ADMINISTRATIVE_USER = "administrative_user"
    END_USER = "end_user"


class DbAdministrativeScopeType(StrEnum):
    """Stored administrative RBAC scope types."""

    MANAGED_ROOT_PATH = "managed_root_path"
