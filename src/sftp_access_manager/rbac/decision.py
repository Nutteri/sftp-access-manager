"""Administrative RBAC authorization decisions."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    """Result of one administrative RBAC authorization check."""

    allowed: bool
    reason: str
    matched_role_id: str | None = None
    matched_scope: str | None = None

