"""Machine-verifiable RBAC classification for every FastAPI route."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from sftp_access_manager.rbac.permissions import (
    HUMAN_READ, HUMAN_CREATE, HUMAN_UPDATE, HUMAN_RESET_PASSWORD, HUMAN_LIFECYCLE,
    ENTITLEMENT_READ, ENTITLEMENT_MANAGE, ROOT_CONFIGURE, JOB_REAPPROVE,
    ACCESS_ROLE_ASSIGN_MEMBER,
    ACCESS_ROLE_REMOVE_MEMBER,
    ACCESS_ROLE_CREATE, ACCESS_ROLE_UPDATE,
    ACCESS_ROLE_READ,
    AUDIT_READ,
    AUTHORIZED_KEY_CREATE,
    AUTHORIZED_KEY_READ,
    AUTHORIZED_KEY_UPDATE,
    DRIFT_READ,
    EFFECTIVE_ACCESS_READ,
    FILESYSTEM_ACCESS_VERIFY,
    FOLDER_CREATE, FOLDER_UPDATE,
    FOLDER_READ,
    GRANT_CREATE,
    GRANT_DISABLE,
    GRANT_ENABLE,
    GRANT_DELETE,
    GRANT_UPDATE,
    GRANT_READ,
    INVENTORY_READ,
    JOB_APPROVE,
    JOB_CREATE,
    JOB_READ,
    PRINCIPAL_CREATE,
    USER_UPDATE,
    USER_CHANGE_ROOT,
    USER_ENABLE,
    USER_SUSPEND,
    USER_EXPIRY,
    USER_CANCEL,
    USER_DISABLE,
    USER_DELETE,
    PRINCIPAL_READ,
    RECONCILE_PLAN_READ,
    SERVICE_IDENTITY_KEY_CREATE,
    SERVICE_IDENTITY_KEY_READ,
    SERVICE_IDENTITY_KEY_UPDATE,
)


class RouteClassification(StrEnum):
    """Supported API route RBAC classifications."""

    IDENTITY = "identity"
    PROTECTED = "protected"
    INTENTIONALLY_PUBLIC = "intentionally_public"
    DEFERRED = "deferred"


@dataclass(frozen=True)
class RbacRouteInventoryEntry:
    """One explicit FastAPI route classification."""

    method: str
    path: str
    handler: str
    classification: RouteClassification
    permissions: tuple[str, ...] = ()
    scope_source: str = "n/a"
    rationale: str = ""

    @property
    def rbac_protected(self) -> bool:
        """Return whether the route requires administrative RBAC."""
        return self.classification is RouteClassification.PROTECTED


def protected(
    method: str,
    path: str,
    handler: str,
    permissions: tuple[str, ...],
    scope_source: str,
) -> RbacRouteInventoryEntry:
    """Build one protected route inventory entry."""
    return RbacRouteInventoryEntry(
        method=method,
        path=path,
        handler=handler,
        classification=RouteClassification.PROTECTED,
        permissions=permissions,
        scope_source=scope_source,
    )


def public(method: str, path: str, handler: str, rationale: str) -> RbacRouteInventoryEntry:
    """Build one intentionally public route inventory entry."""
    return RbacRouteInventoryEntry(
        method=method,
        path=path,
        handler=handler,
        classification=RouteClassification.INTENTIONALLY_PUBLIC,
        rationale=rationale,
    )


FRAMEWORK_PUBLIC_RATIONALE = "FastAPI-generated documentation or OpenAPI discovery endpoint."
CONFIGURED_ROOT = "Configured managed_root."
USER_SCOPES = "Managed user's linked SFTP-root and PermissionGrant.folder.path scopes; configured managed_root fallback."
ROLE_SCOPES = "Access role's represented PermissionGrant.folder.path scopes; configured managed_root fallback."

REQUEST_PERMISSIONS = (HUMAN_READ, HUMAN_CREATE, ENTITLEMENT_READ, ENTITLEMENT_MANAGE, PRINCIPAL_READ, ACCESS_ROLE_READ,
                       FOLDER_READ, GRANT_READ, JOB_CREATE, PRINCIPAL_CREATE, ACCESS_ROLE_CREATE,
                       ACCESS_ROLE_ASSIGN_MEMBER, FOLDER_CREATE, GRANT_CREATE)
OVERVIEW_PERMISSIONS = (HUMAN_READ, ENTITLEMENT_READ, PRINCIPAL_READ, ACCESS_ROLE_READ,
                        FOLDER_READ, GRANT_READ, EFFECTIVE_ACCESS_READ, AUTHORIZED_KEY_READ, JOB_READ)
RBAC_ROUTE_INVENTORY = (
    protected("GET", "/policies", "policy_summary", OVERVIEW_PERMISSIONS + (DRIFT_READ,), CONFIGURED_ROOT),
    protected("GET", "/system-health", "runtime_summary", OVERVIEW_PERMISSIONS + (AUDIT_READ,), CONFIGURED_ROOT),
    protected("GET", "/ownership", "ownership", OVERVIEW_PERMISSIONS, CONFIGURED_ROOT),
    protected("PUT", "/ownership/teams", "save_team", (ROOT_CONFIGURE,), CONFIGURED_ROOT),
    protected("POST", "/ownership/transfers", "transfer", (ROOT_CONFIGURE,), CONFIGURED_ROOT),
    protected("GET", "/access-overview", "access_overview", OVERVIEW_PERMISSIONS, CONFIGURED_ROOT),
    protected("GET", "/access-requests", "list_requests", REQUEST_PERMISSIONS, CONFIGURED_ROOT),
    protected("POST", "/access-requests", "create_request", REQUEST_PERMISSIONS, CONFIGURED_ROOT),
    protected("GET", "/access-requests/options", "options", REQUEST_PERMISSIONS, CONFIGURED_ROOT),
    protected("PUT", "/access-requests/defaults", "set_defaults", REQUEST_PERMISSIONS + (ROOT_CONFIGURE,), CONFIGURED_ROOT),
    protected("GET", "/access-requests/{identifier}", "get_request", REQUEST_PERMISSIONS, CONFIGURED_ROOT),
    protected("PUT", "/access-requests/{identifier}", "edit_request", REQUEST_PERMISSIONS, CONFIGURED_ROOT),
    protected("POST", "/access-requests/{identifier}/cancel", "cancel_request", REQUEST_PERMISSIONS, CONFIGURED_ROOT),
    protected("POST", "/access-requests/{identifier}/submit", "submit_request",
              REQUEST_PERMISSIONS + (RECONCILE_PLAN_READ,), CONFIGURED_ROOT),
    protected("POST", "/access-requests/{identifier}/preview", "preview_request", REQUEST_PERMISSIONS, CONFIGURED_ROOT),
    RbacRouteInventoryEntry("GET", "/api/portal/me", "portal_overview", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("POST", "/api/portal/targets/{identifier}/keys/validate", "validate_key", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("POST", "/api/portal/targets/{identifier}/keys/import", "import_key", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("POST", "/api/portal/targets/{identifier}/keys", "request_key", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("POST", "/api/portal/targets/{identifier}/keys/{key_id}/download", "download_key", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("POST", "/api/portal/targets/{identifier}/keys/{key_id}/revoke", "revoke_key", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("POST", "/identity/administrators/{identifier}/lifecycle/{action}", "manage_admin", RouteClassification.IDENTITY),
    protected("GET", "/identity/end-users", "list_people", (HUMAN_READ, ENTITLEMENT_READ), CONFIGURED_ROOT),
    protected("POST", "/identity/end-users", "create_person", (HUMAN_CREATE,), CONFIGURED_ROOT),
    protected("PATCH", "/identity/end-users/{identifier}", "update_person", (HUMAN_UPDATE,), CONFIGURED_ROOT),
    protected("POST", "/identity/end-users/{identifier}/enrollment-policy", "update_enrollment", (HUMAN_UPDATE,), CONFIGURED_ROOT),
    protected("POST", "/identity/end-users/{identifier}/lifecycle/{action}", "manage_person", (HUMAN_LIFECYCLE, ENTITLEMENT_MANAGE), CONFIGURED_ROOT),
    RbacRouteInventoryEntry("GET", "/identity/login-evidence", "login_evidence", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("POST", "/identity/administrators/{identifier}/reset-restrictions", "unlock_admin", RouteClassification.IDENTITY),
    protected("POST", "/identity/end-users/{identifier}/reset-restrictions", "unlock_person", (HUMAN_RESET_PASSWORD,), CONFIGURED_ROOT),
    protected("POST", "/identity/end-users/{identifier}/reset", "reset_person", (HUMAN_RESET_PASSWORD,), CONFIGURED_ROOT),
    protected("POST", "/identity/end-users/{identifier}/entitlements", "create_entitlement", (ENTITLEMENT_MANAGE,), CONFIGURED_ROOT),
    protected("POST", "/identity/end-users/{identifier}/entitlements/{grant_id}/{action}", "manage_entitlement", (ENTITLEMENT_MANAGE,), CONFIGURED_ROOT),
    public("GET", "/openapi.json", "openapi", FRAMEWORK_PUBLIC_RATIONALE),
    public("HEAD", "/openapi.json", "openapi", FRAMEWORK_PUBLIC_RATIONALE),
    public("GET", "/docs", "swagger_ui_html", FRAMEWORK_PUBLIC_RATIONALE),
    public("HEAD", "/docs", "swagger_ui_html", FRAMEWORK_PUBLIC_RATIONALE),
    public("GET", "/docs/oauth2-redirect", "swagger_ui_redirect", FRAMEWORK_PUBLIC_RATIONALE),
    public("HEAD", "/docs/oauth2-redirect", "swagger_ui_redirect", FRAMEWORK_PUBLIC_RATIONALE),
    public("GET", "/redoc", "redoc_html", FRAMEWORK_PUBLIC_RATIONALE),
    public("HEAD", "/redoc", "redoc_html", FRAMEWORK_PUBLIC_RATIONALE),
    public("GET", "/health", "health", "Liveness endpoint with no management-plane data."),
    public("POST", "/auth/login", "login", "Verifies a password before issuing a session."),
    RbacRouteInventoryEntry("GET", "/auth/session", "session_info", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("POST", "/auth/password", "change_password", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("POST", "/auth/logout", "logout", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("GET", "/identity/administrators", "administrators", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("POST", "/identity/administrators", "create_administrator", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("PUT", "/identity/administrators/{identifier}/roots", "assign_roots", RouteClassification.IDENTITY),
    RbacRouteInventoryEntry("POST", "/identity/administrators/{identifier}/reset", "reset_password", RouteClassification.IDENTITY),
    protected("PATCH", "/users/{user_id}", "edit_user", (PRINCIPAL_READ, USER_UPDATE, USER_CHANGE_ROOT, FOLDER_READ), USER_SCOPES),
    protected("POST", "/users/{user_id}/cancel", "cancel_lifecycle", (USER_CANCEL, PRINCIPAL_READ), CONFIGURED_ROOT),
    protected("POST", "/users/{user_id}/suspend", "suspend_user", (USER_SUSPEND, JOB_CREATE, INVENTORY_READ), CONFIGURED_ROOT),
    protected("POST", "/users/{user_id}/enable", "enable_user", (USER_ENABLE, JOB_CREATE, INVENTORY_READ), CONFIGURED_ROOT),
    protected("POST", "/users/{user_id}/expiry", "set_user_expiry", (USER_EXPIRY, JOB_CREATE, INVENTORY_READ), CONFIGURED_ROOT),
    protected("POST", "/users/{user_id}/disable", "disable_user",
              (USER_DISABLE, JOB_CREATE, INVENTORY_READ), CONFIGURED_ROOT),
    protected("POST", "/users/{user_id}/delete", "delete_user",
              (USER_DELETE, JOB_CREATE, INVENTORY_READ), CONFIGURED_ROOT),
    protected("POST", "/users", "create_user", (PRINCIPAL_CREATE,), CONFIGURED_ROOT),
    protected("GET", "/users", "list_users", (PRINCIPAL_READ,), USER_SCOPES),
    protected("GET", "/users/readiness", "list_user_readiness", (PRINCIPAL_READ,), USER_SCOPES),
    protected("GET", "/users/workflows", "list_user_workflows", (PRINCIPAL_READ,), USER_SCOPES),
    protected(
        "POST",
        "/users/workflows/reconcile-job",
        "create_bulk_workflow_reconcile_job",
        (PRINCIPAL_READ, RECONCILE_PLAN_READ, JOB_CREATE),
        USER_SCOPES,
    ),
    protected("GET", "/users/{user_id}", "get_user", (PRINCIPAL_READ,), USER_SCOPES),
    protected("GET", "/users/{user_id}/readiness", "get_user_readiness", (PRINCIPAL_READ,), USER_SCOPES),
    protected("GET", "/users/{user_id}/next-steps", "get_user_next_steps", (PRINCIPAL_READ,), USER_SCOPES),
    protected("GET", "/users/{user_id}/workflow-events", "get_user_workflow_events", (PRINCIPAL_READ,), USER_SCOPES),
    protected(
        "POST",
        "/users/{user_id}/workflow/reconcile-job",
        "create_user_workflow_reconcile_job",
        (PRINCIPAL_READ, RECONCILE_PLAN_READ, JOB_CREATE),
        USER_SCOPES,
    ),
    protected(
        "GET", "/users/{user_id}/roles/{role_id}/removal-preview", "preview_role_removal",
        (PRINCIPAL_READ, ACCESS_ROLE_READ, EFFECTIVE_ACCESS_READ, ACCESS_ROLE_REMOVE_MEMBER), USER_SCOPES,
    ),
    protected(
        "DELETE", "/users/{user_id}/roles/{role_id}", "remove_user_role",
        (PRINCIPAL_READ, ACCESS_ROLE_READ, EFFECTIVE_ACCESS_READ, ACCESS_ROLE_REMOVE_MEMBER, JOB_CREATE), USER_SCOPES,
    ),
    protected(
        "POST",
        "/users/{user_id}/roles/{role_id}",
        "assign_user_role",
        (ACCESS_ROLE_ASSIGN_MEMBER,),
        ROLE_SCOPES,
    ),
    protected(
        "POST",
        "/users/{user_id}/authorized-keys",
        "create_inbound_authorized_key",
        (AUTHORIZED_KEY_CREATE,),
        USER_SCOPES,
    ),
    protected(
        "GET",
        "/users/{user_id}/authorized-keys",
        "list_inbound_authorized_keys",
        (AUTHORIZED_KEY_READ,),
        USER_SCOPES,
    ),
    protected(
        "GET",
        "/users/{user_id}/authorized-keys/{key_id}",
        "get_inbound_authorized_key",
        (AUTHORIZED_KEY_READ,),
        USER_SCOPES,
    ),
    protected(
        "PATCH",
        "/users/{user_id}/authorized-keys/{key_id}",
        "set_inbound_authorized_key_enabled",
        (AUTHORIZED_KEY_UPDATE,),
        USER_SCOPES,
    ),
    protected(
        "POST",
        "/users/{user_id}/service-identity-keys",
        "create_service_account_identity_key",
        (SERVICE_IDENTITY_KEY_CREATE,),
        USER_SCOPES,
    ),
    protected(
        "GET",
        "/users/{user_id}/service-identity-keys",
        "list_service_account_identity_keys",
        (SERVICE_IDENTITY_KEY_READ,),
        USER_SCOPES,
    ),
    protected(
        "GET",
        "/users/{user_id}/service-identity-keys/{key_id}",
        "get_service_account_identity_key",
        (SERVICE_IDENTITY_KEY_READ,),
        USER_SCOPES,
    ),
    protected(
        "PATCH",
        "/users/{user_id}/service-identity-keys/{key_id}",
        "set_service_account_identity_key_enabled",
        (SERVICE_IDENTITY_KEY_UPDATE,),
        USER_SCOPES,
    ),
    protected("GET", "/roles/{role_id}/preview", "preview_role", (ACCESS_ROLE_READ,), ROLE_SCOPES),
    protected("PATCH", "/roles/{role_id}", "edit_role", (ACCESS_ROLE_READ, ACCESS_ROLE_UPDATE), ROLE_SCOPES),
    protected("POST", "/roles/{role_id}/lifecycle", "change_role", (ACCESS_ROLE_READ, ACCESS_ROLE_UPDATE), ROLE_SCOPES),
    protected("POST", "/roles/{role_id}/delete", "retire_role",
              (ACCESS_ROLE_READ, ACCESS_ROLE_UPDATE, JOB_CREATE, INVENTORY_READ), ROLE_SCOPES),
    protected("POST", "/roles", "create_role", (ACCESS_ROLE_CREATE,), CONFIGURED_ROOT),
    protected("GET", "/roles", "list_roles", (ACCESS_ROLE_READ,), ROLE_SCOPES),
    protected("GET", "/roles/{role_id}", "get_role", (ACCESS_ROLE_READ,), ROLE_SCOPES),
    protected("GET", "/folders/{folder_id}/preview", "preview_folder", (FOLDER_READ,), "Persisted Folder.path."),
    protected("PATCH", "/folders/{folder_id}", "edit_folder", (FOLDER_READ, FOLDER_UPDATE), "Persisted Folder.path."),
    protected("POST", "/folders/{folder_id}/lifecycle", "change_folder",
              (FOLDER_READ, FOLDER_UPDATE), "Persisted Folder.path."),
    protected("POST", "/folders/{folder_id}/delete", "retire_folder",
              (FOLDER_READ, FOLDER_UPDATE, JOB_CREATE), "Persisted Folder.path."),
    protected("POST", "/folders", "create_folder", (FOLDER_CREATE,), "Validated request folder path."),
    protected("GET", "/folders", "list_folders", (FOLDER_READ,), "Persisted Folder.path; filtered per record."),
    protected("POST", "/folders/{folder_id}/filesystem-access/{user_id}", "verify_filesystem_access",
              (FILESYSTEM_ACCESS_VERIFY, EFFECTIVE_ACCESS_READ), "Persisted folder path."),
    protected("GET", "/folders/{folder_id}/filesystem-access", "folder_filesystem_checks",
              (FILESYSTEM_ACCESS_VERIFY, EFFECTIVE_ACCESS_READ), "Persisted folder path."),
    protected("GET", "/folders/{folder_id}", "get_folder", (FOLDER_READ,), "Persisted Folder.path."),
    protected(
        "POST",
        "/permission-grants",
        "create_permission_grant",
        (GRANT_CREATE, GRANT_DISABLE, JOB_CREATE, RECONCILE_PLAN_READ),
        "Related persisted Folder.path. Additional rights only for temporary grants.",
    ),
    protected(
        "GET",
        "/permission-grants",
        "list_permission_grants",
        (GRANT_READ,),
        "Related persisted Folder.path; filtered per record.",
    ),
    protected("POST", "/grant-revocations/preview", "preview_grant_revocations",
              (GRANT_READ, GRANT_DISABLE, EFFECTIVE_ACCESS_READ, JOB_CREATE, RECONCILE_PLAN_READ), "Every folder."),
    protected("POST", "/grant-revocations", "confirm_grant_revocations",
              (GRANT_READ, GRANT_DISABLE, EFFECTIVE_ACCESS_READ, JOB_CREATE, RECONCILE_PLAN_READ), "Every folder."),
    protected("POST", "/permission-grants/{grant_id}/cancel-expiry", "cancel_grant_expiry",
              (GRANT_READ, GRANT_ENABLE), "Persisted folder path."),
    protected("POST", "/permission-grants/{grant_id}/preview", "preview_permission_grant",
              (GRANT_READ, EFFECTIVE_ACCESS_READ, RECONCILE_PLAN_READ), "Persisted folder path."),
    protected("GET", "/permission-grants/{grant_id}/enforcement", "grant_enforcement",
              (GRANT_READ, JOB_READ, RECONCILE_PLAN_READ), "Persisted folder path."),
    protected("GET", "/permission-grants/{grant_id}", "get_permission_grant", (GRANT_READ,), "Persisted folder path."),
    protected("PATCH", "/permission-grants/{grant_id}", "update_permission_grant",
              (GRANT_UPDATE, GRANT_READ, EFFECTIVE_ACCESS_READ, JOB_CREATE, RECONCILE_PLAN_READ), "Persisted folder path."),
    protected("POST", "/permission-grants/{grant_id}/disable", "disable_permission_grant",
              (GRANT_DISABLE, GRANT_READ, EFFECTIVE_ACCESS_READ, JOB_CREATE, RECONCILE_PLAN_READ), "Persisted folder path."),
    protected("POST", "/permission-grants/{grant_id}/enable", "enable_permission_grant",
              (GRANT_ENABLE, GRANT_READ, EFFECTIVE_ACCESS_READ, JOB_CREATE, RECONCILE_PLAN_READ), "Persisted folder path."),
    protected("DELETE", "/permission-grants/{grant_id}", "delete_permission_grant",
              (GRANT_DELETE, GRANT_READ, EFFECTIVE_ACCESS_READ, JOB_CREATE, RECONCILE_PLAN_READ), "Persisted folder path."),
    protected("POST", "/roles/{role_id}/folders/{folder_id}/reconcile", "reconcile_grant_pair",
              (GRANT_READ, JOB_CREATE, RECONCILE_PLAN_READ), "Persisted folder path."),
    protected(
        "POST",
        "/jobs/plan",
        "create_plan_job",
        (JOB_CREATE, RECONCILE_PLAN_READ),
        "Explicit request managed_root; configured managed_root fallback.",
    ),
    protected(
        "POST",
        "/jobs/preview-apply",
        "create_preview_apply_job",
        (JOB_CREATE, RECONCILE_PLAN_READ),
        "Explicit request managed_root; configured managed_root fallback.",
    ),
    protected(
        "GET",
        "/jobs",
        "list_jobs",
        (JOB_READ,),
        "Every persisted JobAction.resource_scope; job payload managed_root fallback; filtered per job.",
    ),
    protected(
        "GET",
        "/jobs/{job_id}",
        "get_job",
        (JOB_READ,),
        "Every persisted JobAction.resource_scope; job payload managed_root fallback.",
    ),
    protected(
        "GET",
        "/jobs/{job_id}/actions",
        "list_job_actions",
        (JOB_READ,),
        "Persisted JobAction.resource_scope; filtered per action.",
    ),
    protected(
        "GET",
        "/jobs/{job_id}/actions/{action_id}",
        "get_job_action",
        (JOB_READ,),
        "Persisted JobAction.resource_scope.",
    ),
    protected("GET", "/jobs/{job_id}/request-approval", "request_review", (JOB_READ, JOB_APPROVE),
              "Selected root and every persisted action scope."),
    protected("POST", "/jobs/{job_id}/request-approval", "request_decision", (JOB_READ, JOB_APPROVE),
              "Selected root and every persisted action scope."),
    protected("POST", "/jobs/{job_id}/decision", "review_job", (JOB_READ, JOB_APPROVE),
              "All persisted job action scopes."),
    protected(
        "POST",
        "/jobs/{job_id}/actions/{action_id}/approve",
        "approve_job_action",
        (JOB_APPROVE,),
        "Persisted JobAction.resource_scope.",
    ),
    protected(
        "POST",
        "/jobs/{job_id}/actions/{action_id}/reapprove",
        "reapprove_job_action",
        (JOB_APPROVE, JOB_REAPPROVE),
        "Persisted JobAction.resource_scope.",
    ),
    protected(
        "GET",
        "/effective-access/users/{user_id}",
        "get_user_effective_access",
        (EFFECTIVE_ACCESS_READ,),
        "Effective-access folder path; filtered per relationship.",
    ),
    protected(
        "GET",
        "/effective-access/folders/{folder_id}",
        "get_folder_effective_access",
        (EFFECTIVE_ACCESS_READ,),
        "Persisted Folder.path.",
    ),
    protected(
        "GET",
        "/effective-access/users/{user_id}/folders/{folder_id}",
        "explain_user_folder_effective_access",
        (EFFECTIVE_ACCESS_READ,),
        "Persisted Folder.path.",
    ),
    protected("GET", "/inventory/users", "inventory_users", (INVENTORY_READ,), CONFIGURED_ROOT),
    protected("GET", "/inventory/groups", "inventory_groups", (INVENTORY_READ,), CONFIGURED_ROOT),
    protected(
        "GET",
        "/inventory/filesystem",
        "inventory_filesystem",
        (INVENTORY_READ,),
        "Explicit request path; configured managed_root fallback.",
    ),
    protected(
        "GET",
        "/inventory/acls",
        "inventory_acls",
        (INVENTORY_READ,),
        "Explicit request path; configured managed_root fallback.",
    ),
    protected(
        "GET",
        "/inventory/managed-sftp-roots",
        "inventory_managed_sftp_roots",
        (INVENTORY_READ,),
        CONFIGURED_ROOT,
    ),
    protected(
        "GET",
        "/inventory/selinux",
        "inventory_selinux",
        (INVENTORY_READ,),
        "Explicit request path; configured managed_root fallback.",
    ),
    protected(
        "GET",
        "/inventory/authorized-keys",
        "inventory_authorized_keys",
        (INVENTORY_READ,),
        CONFIGURED_ROOT,
    ),
    protected("POST", "/findings/{identifier}/preview", "preview_repair",
              OVERVIEW_PERMISSIONS + (DRIFT_READ, INVENTORY_READ, RECONCILE_PLAN_READ), CONFIGURED_ROOT),
    protected("POST", "/findings/{identifier}/reconcile", "submit_repair",
              OVERVIEW_PERMISSIONS + (DRIFT_READ, INVENTORY_READ, RECONCILE_PLAN_READ, ROOT_CONFIGURE, JOB_CREATE), CONFIGURED_ROOT),
    protected("POST", "/findings/{identifier}/review", "review_repair",
              OVERVIEW_PERMISSIONS + (DRIFT_READ, INVENTORY_READ, RECONCILE_PLAN_READ, ROOT_CONFIGURE, JOB_APPROVE), CONFIGURED_ROOT),
    protected("POST", "/findings/{identifier}/verify", "verify_repair",
              OVERVIEW_PERMISSIONS + (DRIFT_READ, INVENTORY_READ, FILESYSTEM_ACCESS_VERIFY), CONFIGURED_ROOT),
    protected("GET", "/findings", "list_findings", OVERVIEW_PERMISSIONS + (DRIFT_READ, INVENTORY_READ), CONFIGURED_ROOT),
    protected("GET", "/findings/{identifier}", "finding_detail", OVERVIEW_PERMISSIONS + (DRIFT_READ, INVENTORY_READ), CONFIGURED_ROOT),
    protected("POST", "/findings/{identifier}", "change_finding",
              OVERVIEW_PERMISSIONS + (DRIFT_READ, INVENTORY_READ, ROOT_CONFIGURE), CONFIGURED_ROOT),
    protected("GET", "/resource-health", "current_health",
              OVERVIEW_PERMISSIONS + (DRIFT_READ, INVENTORY_READ), CONFIGURED_ROOT),
    protected("POST", "/resource-health/refresh", "refresh_health",
              OVERVIEW_PERMISSIONS + (DRIFT_READ, INVENTORY_READ, FILESYSTEM_ACCESS_VERIFY), CONFIGURED_ROOT),
    protected("GET", "/drift-report", "get_drift_report", (DRIFT_READ,), CONFIGURED_ROOT),
    protected("GET", "/reconcile/plan", "get_reconcile_plan", (RECONCILE_PLAN_READ,), CONFIGURED_ROOT),
    protected("GET", "/audit-events", "list_audit_events", (AUDIT_READ,), CONFIGURED_ROOT),
)

DEFERRED_ROUTES = tuple(
    entry for entry in RBAC_ROUTE_INVENTORY if entry.classification is RouteClassification.DEFERRED
)
