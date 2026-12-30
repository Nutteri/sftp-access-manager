"""Administrative RBAC errors."""

from __future__ import annotations


class AuthorizationError(Exception):
    """Base class for administrative RBAC authorization errors."""


class AuthorizationDenied(AuthorizationError):
    """Raised when administrative RBAC denies an operation."""

