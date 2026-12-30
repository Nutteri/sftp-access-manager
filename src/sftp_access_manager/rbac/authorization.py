"""Central administrative RBAC authorization service."""

from __future__ import annotations

from typing import Any

from sftp_access_manager.database.models import (
    AdministrativeRoleAssignment,
    DbAdministrativeScopeType,
    DbPrincipalType,
    Principal,
)
from sftp_access_manager.database.repositories import AdministrativeRoleAssignmentRepository
from sftp_access_manager.rbac.decision import AuthorizationDecision
from sftp_access_manager.rbac.errors import AuthorizationDenied
from sftp_access_manager.rbac.permissions import KNOWN_PERMISSIONS
from sftp_access_manager.rbac.scopes import InvalidScopeError, path_scope_contains


class AuthorizationService:
    """Evaluate administrative permissions against explicit administrative scopes."""

    def __init__(self, assignments: AdministrativeRoleAssignmentRepository) -> None:
        self.assignments = assignments

    def can(
        self,
        actor: Principal,
        permission: str,
        scope: str,
        context: dict[str, Any] | None = None,
    ) -> AuthorizationDecision:
        """Return whether an actor has a permission for a requested scope.

        ``context`` is accepted for future ABAC constraints and intentionally
        ignored in this strict Core RBAC phase.
        """
        _ = context
        if permission not in KNOWN_PERMISSIONS:
            return deny(f"unknown permission: {permission}")
        if not actor.is_active:
            return deny("principal is inactive")
        if actor.principal_type == DbPrincipalType.SUPERUSER or actor.deleted_at:
            return deny("operational permissions unavailable")
        if actor.principal_type == DbPrincipalType.END_USER:
            return deny("end_user principals cannot use administrative permissions")

        try:
            path_scope_contains(scope, scope)
            selected = self.assignments.session.info.get("root_path")
            if selected and (scope.startswith("//") or not path_scope_contains(selected, scope)):
                return deny("outside selected root")
        except InvalidScopeError as exc:
            return deny(str(exc))

        for assignment in self.assignments.list_for_principal(actor.id, active_only=True):
            if selected and (not assignment.scope or assignment.scope.scope_value != selected):
                continue
            decision = self._decision_for_assignment(assignment, permission=permission, scope=scope)
            if decision.allowed:
                return decision

        return deny("no active administrative role assignment grants the requested permission and scope")

    def require(
        self,
        actor: Principal,
        permission: str,
        scope: str,
        context: dict[str, Any] | None = None,
    ) -> None:
        """Raise AuthorizationDenied unless ``actor`` is authorized."""
        decision = self.can(actor, permission, scope, context=context)
        if not decision.allowed:
            raise AuthorizationDenied(decision.reason)

    def _decision_for_assignment(
        self,
        assignment: AdministrativeRoleAssignment,
        *,
        permission: str,
        scope: str,
    ) -> AuthorizationDecision:
        if not assignment.is_active:
            return deny("assignment is inactive")
        if assignment.role is None or not assignment.role.is_active:
            return deny("administrative role is inactive")
        if assignment.scope is None:
            return deny("administrative role assignment has no scope")
        if assignment.scope.scope_type is not DbAdministrativeScopeType.MANAGED_ROOT_PATH:
            return deny(f"unsupported administrative scope type: {assignment.scope.scope_type}")
        if not role_contains_permission(assignment, permission):
            return deny("administrative role does not contain the requested permission")
        try:
            if not path_scope_contains(assignment.scope.scope_value, scope):
                return deny("requested scope is outside assignment scope")
        except InvalidScopeError as exc:
            return deny(str(exc))
        return AuthorizationDecision(
            allowed=True,
            reason=f"permission granted by administrative role {assignment.role.name}",
            matched_role_id=assignment.role_id,
            matched_scope=assignment.scope.scope_value,
        )


def role_contains_permission(assignment: AdministrativeRoleAssignment, permission: str) -> bool:
    """Return whether an assignment role contains a named permission."""
    return any(role_permission.permission.name == permission for role_permission in assignment.role.role_permissions)


def deny(reason: str) -> AuthorizationDecision:
    """Return an explicit deny decision."""
    return AuthorizationDecision(allowed=False, reason=reason)

