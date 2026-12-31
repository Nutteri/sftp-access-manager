# RBAC Route Inventory

This document records the administrative RBAC classification of every route
exposed by the SFTP Access Manager FastAPI application. See the [predefined role matrix](permissions.md). Some permissions apply only to specific payload fields. Changing expiry during enablement requires `user.expiry` and setting expiry during request submission requires `grant.disable`.

The machine-verifiable source of truth is
`src/sftp_access_manager/api/rbac_route_inventory.py`. Tests enumerate the live
FastAPI router and fail when a route is added, removed, or changed without an
inventory update.

## Classifications

| Classification | Meaning |
| --- | --- |
| `identity` | Authenticated session or dedicated superuser gate. |
| `protected` | The route resolves `get_current_principal()` and authorizes through `AuthorizationService`. |
| `intentionally_public` | The route intentionally exposes no management-plane operation requiring RBAC. |
| `deferred` | The route is known but intentionally awaits a later enforcement phase. |

There are currently no deferred routes.

## Intentionally Public Routes

| Method | Route | Handler | Rationale |
| --- | --- | --- | --- |
| `GET` | `/health` | `health` | Liveness only; returns no management-plane data. |
| `GET`, `HEAD` | `/openapi.json` | `openapi` | FastAPI-generated OpenAPI discovery endpoint. |
| `GET`, `HEAD` | `/docs` | `swagger_ui_html` | FastAPI-generated Swagger UI. |
| `GET`, `HEAD` | `/docs/oauth2-redirect` | `swagger_ui_redirect` | FastAPI-generated Swagger redirect. |
| `GET`, `HEAD` | `/redoc` | `redoc_html` | FastAPI-generated ReDoc UI. |

## Protected Routes

| Method | Route | Handler | Permission(s) | Scope source |
| --- | --- | --- | --- | --- |
| `PATCH` | `/users/{user_id}` | `edit_user` | `principal.read`, `user.update` for profile, `user.change_root` and `folder.read` for root changes | Current and destination scopes. |
| `POST` | `/users/{user_id}/cancel` | `cancel_lifecycle` | `user.cancel`, `principal.read` | Configured root and represented scopes. |
| `POST` | `/users/{user_id}/suspend` | `suspend_user` | `user.suspend`, `job.create`, `inventory.read` | Configured root and represented scopes. |
| `POST` | `/users/{user_id}/enable` | `enable_user` | `user.enable`, `job.create`, `inventory.read` | Configured root and represented scopes. |
| `POST` | `/users/{user_id}/expiry` | `set_user_expiry` | `user.expiry`, `job.create`, `inventory.read` | Configured root and represented scopes. |
| `POST` | `/users/{user_id}/disable` | `disable_user` | `user.disable`, `job.create`, `inventory.read` | Configured root and all represented user scopes. |
| `POST` | `/users/{user_id}/delete` | `delete_user` | `user.delete`, `job.create`, `inventory.read` | Same scopes, after successful disable. |
| `POST` | `/users` | `create_user` | `principal.create` | Configured `managed_root`. |
| `GET` | `/users` | `list_users` | `principal.read` | User represented linked SFTP-root and grant-folder scopes; configured-root fallback; filtered per record. |
| `GET` | `/users/readiness` | `list_user_readiness` | `principal.read` | User represented linked SFTP-root and grant-folder scopes; configured-root fallback; filtered per record before readiness assessment. |
| `GET` | `/users/workflows` | `list_user_workflows` | `principal.read` | User represented linked SFTP-root and grant-folder scopes; configured-root fallback; filtered per record before workflow assessment. |
| `POST` | `/users/workflows/reconcile-job` | `create_bulk_workflow_reconcile_job` | `principal.read`, `reconcile_plan.read`, `job.create` | Every selected user represented linked SFTP-root and grant-folder scope; configured-root fallback; whole request fails if any selected user is unauthorized. |
| `GET` | `/users/{user_id}` | `get_user` | `principal.read` | Every user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `GET` | `/users/{user_id}/readiness` | `get_user_readiness` | `principal.read` | Every user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `GET` | `/users/{user_id}/next-steps` | `get_user_next_steps` | `principal.read` | Every user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `GET` | `/users/{user_id}/workflow-events` | `get_user_workflow_events` | `principal.read` | Every user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `POST` | `/users/{user_id}/workflow/reconcile-job` | `create_user_workflow_reconcile_job` | `principal.read`, `reconcile_plan.read`, `job.create` | Every user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `GET` | `/users/{user_id}/roles/{role_id}/removal-preview` | `preview_role_removal` | `principal.read`, `effective_access.read`, `access_role.read`, `access_role.remove_member` | Read user and effective access across the user scopes. Read and remove the role across its grant scopes. |
| `DELETE` | `/users/{user_id}/roles/{role_id}` | `remove_user_role` | `principal.read`, `effective_access.read`, `access_role.read`, `access_role.remove_member`, `job.create` | Same as preview, plus job creation across the role scopes. |
| `POST` | `/users/{user_id}/roles/{role_id}` | `assign_user_role` | `access_role.assign_member` | Every access-role represented grant-folder scope; configured-root fallback. |
| `POST` | `/users/{user_id}/authorized-keys` | `create_inbound_authorized_key` | `authorized_key.create` | Every target-user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `GET` | `/users/{user_id}/authorized-keys` | `list_inbound_authorized_keys` | `authorized_key.read` | Every target-user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `GET` | `/users/{user_id}/authorized-keys/{key_id}` | `get_inbound_authorized_key` | `authorized_key.read` | Every target-user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `PATCH` | `/users/{user_id}/authorized-keys/{key_id}` | `set_inbound_authorized_key_enabled` | `authorized_key.update` | Every target-user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `POST` | `/users/{user_id}/service-identity-keys` | `create_service_account_identity_key` | `service_identity_key.create` | Every target-user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `GET` | `/users/{user_id}/service-identity-keys` | `list_service_account_identity_keys` | `service_identity_key.read` | Every target-user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `GET` | `/users/{user_id}/service-identity-keys/{key_id}` | `get_service_account_identity_key` | `service_identity_key.read` | Every target-user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `PATCH` | `/users/{user_id}/service-identity-keys/{key_id}` | `set_service_account_identity_key_enabled` | `service_identity_key.update` | Every target-user represented linked SFTP-root and grant-folder scope; configured-root fallback. |
| `POST` | `/roles` | `create_role` | `access_role.create` | Configured `managed_root`. |
| `GET` | `/roles` | `list_roles` | `access_role.read` | Access-role represented grant-folder scopes; configured-root fallback; filtered per record. |
| `GET` | `/roles/{role_id}/preview` | `preview_role` | `access_role.read` | Root and represented scopes. |
| `PATCH` | `/roles/{role_id}` | `edit_role` | `access_role.read`, `access_role.update` | Root and represented scopes. |
| `POST` | `/roles/{role_id}/lifecycle` | `change_role` | `access_role.read`, `access_role.update` | Root and represented scopes. |
| `POST` | `/roles/{role_id}/delete` | `retire_role` | `access_role.read`, `access_role.update`, `job.create`, `inventory.read` | Root and represented scopes. |
| `GET` | `/roles/{role_id}` | `get_role` | `access_role.read` | Every access-role represented grant-folder scope; configured-root fallback. |
| `POST` | `/folders` | `create_folder` | `folder.create` | Validated request folder path. |
| `GET` | `/folders` | `list_folders` | `folder.read` | Persisted `Folder.path`; filtered per record. |
| `GET` | `/folders/{folder_id}/preview` | `preview_folder` | `folder.read` | Persisted folder path. |
| `PATCH` | `/folders/{folder_id}` | `edit_folder` | `folder.read`, `folder.update` | Persisted folder path. |
| `POST` | `/folders/{folder_id}/lifecycle` | `change_folder` | `folder.read`, `folder.update` | Persisted folder path. |
| `POST` | `/folders/{folder_id}/delete` | `retire_folder` | `folder.read`, `folder.update`, `job.create` | Persisted folder path. |
| `GET` | `/folders/{folder_id}` | `get_folder` | `folder.read` | Persisted `Folder.path`. |
| `POST` | `/folders/{folder_id}/filesystem-access/{user_id}` | `verify_filesystem_access` | `filesystem_access.verify`, `effective_access.read` | Persisted folder path. |
| `GET` | `/folders/{folder_id}/filesystem-access` | `folder_filesystem_checks` | `filesystem_access.verify`, `effective_access.read` | Persisted folder path. |
| `POST` | `/grant-revocations/preview` | `preview_grant_revocations` | `grant.read`, `grant.disable`, `effective_access.read`, `job.create`, `reconcile_plan.read` | Every selected folder. |
| `POST` | `/grant-revocations` | `confirm_grant_revocations` | `grant.read`, `grant.disable`, `effective_access.read`, `job.create`, `reconcile_plan.read` | Every selected folder. |
| `POST` | `/permission-grants/{grant_id}/cancel-expiry` | `cancel_grant_expiry` | `grant.read`, `grant.enable` | Persisted folder path. |
| `POST` | `/permission-grants/{grant_id}/preview` | `preview_permission_grant` | `grant.read`, `effective_access.read`, `reconcile_plan.read` | Persisted folder path. |
| `GET` | `/permission-grants/{grant_id}/enforcement` | `grant_enforcement` | `grant.read`, `job.read`, `reconcile_plan.read` | Folder and latest job scopes. |
| `GET` | `/permission-grants/{grant_id}` | `get_permission_grant` | `grant.read` | Persisted folder path. |
| `PATCH` | `/permission-grants/{grant_id}` | `update_permission_grant` | `grant.update`, `grant.read`, `effective_access.read`, `job.create`, `reconcile_plan.read` | Persisted folder path. |
| `POST` | `/permission-grants/{grant_id}/disable` | `disable_permission_grant` | `grant.disable`, `grant.read`, `effective_access.read`, `job.create`, `reconcile_plan.read` | Persisted folder path. |
| `POST` | `/permission-grants/{grant_id}/enable` | `enable_permission_grant` | `grant.enable`, `grant.read`, `effective_access.read`, `job.create`, `reconcile_plan.read` | Persisted folder path. |
| `DELETE` | `/permission-grants/{grant_id}` | `delete_permission_grant` | `grant.delete`, `grant.read`, `effective_access.read`, `job.create`, `reconcile_plan.read` | Persisted folder path. |
| `POST` | `/roles/{role_id}/folders/{folder_id}/reconcile` | `reconcile_grant_pair` | `grant.read`, `job.create`, `reconcile_plan.read` | Persisted folder path. |
| `POST` | `/permission-grants` | `create_permission_grant` | `grant.create`, plus `grant.disable`, `job.create`, `reconcile_plan.read` for temporary grants | Related persisted `Folder.path`. |
| `GET` | `/permission-grants` | `list_permission_grants` | `grant.read` | Related persisted `Folder.path`; filtered per record. |
| `POST` | `/jobs/plan` | `create_plan_job` | `job.create`, `reconcile_plan.read` | Explicit request `managed_root`; configured-root fallback. |
| `POST` | `/jobs/preview-apply` | `create_preview_apply_job` | `job.create`, `reconcile_plan.read` | Explicit request `managed_root`; configured-root fallback. |
| `GET` | `/jobs` | `list_jobs` | `job.read` | Every persisted `JobAction.resource_scope`; job payload `managed_root` fallback; filtered per job. |
| `GET` | `/jobs/{job_id}` | `get_job` | `job.read` | Every persisted `JobAction.resource_scope`; job payload `managed_root` fallback. |
| `GET` | `/jobs/{job_id}/actions` | `list_job_actions` | `job.read` | Persisted `JobAction.resource_scope`; filtered per action. |
| `GET` | `/jobs/{job_id}/actions/{action_id}` | `get_job_action` | `job.read` | Persisted `JobAction.resource_scope`. |
| `POST` | `/jobs/{job_id}/decision` | `review_job` | `job.read`, `job.approve` | All persisted job action scopes. |
| `POST` | `/jobs/{job_id}/actions/{action_id}/approve` | `approve_job_action` | `job.approve` | Persisted `JobAction.resource_scope`. |
| `POST` | `/jobs/{job_id}/actions/{action_id}/reapprove` | `reapprove_job_action` | `job.approve`, `job.reapprove` | Persisted `JobAction.resource_scope`. |
| `GET` | `/effective-access/users/{user_id}` | `get_user_effective_access` | `effective_access.read` | Effective-access folder path; filtered per relationship. |
| `GET` | `/effective-access/folders/{folder_id}` | `get_folder_effective_access` | `effective_access.read` | Persisted `Folder.path`. |
| `GET` | `/effective-access/users/{user_id}/folders/{folder_id}` | `explain_user_folder_effective_access` | `effective_access.read` | Persisted `Folder.path`. |
| `GET` | `/inventory/users` | `inventory_users` | `inventory.read` | Configured `managed_root`. |
| `GET` | `/inventory/groups` | `inventory_groups` | `inventory.read` | Configured `managed_root`. |
| `GET` | `/inventory/filesystem` | `inventory_filesystem` | `inventory.read` | Explicit request path; configured-root fallback. |
| `GET` | `/inventory/acls` | `inventory_acls` | `inventory.read` | Explicit request path; configured-root fallback. |
| `GET` | `/inventory/managed-sftp-roots` | `inventory_managed_sftp_roots` | `inventory.read` | Configured `managed_root`. |
| `GET` | `/inventory/selinux` | `inventory_selinux` | `inventory.read` | Explicit request path; configured-root fallback. |
| `GET` | `/inventory/authorized-keys` | `inventory_authorized_keys` | `inventory.read` | Configured `managed_root`. |
| `GET` | `/drift-report` | `get_drift_report` | `drift.read` | Configured `managed_root`. |
| `GET` | `/reconcile/plan` | `get_reconcile_plan` | `reconcile_plan.read` | Configured `managed_root`. |
| `GET` | `/audit-events` | `list_audit_events` | `audit.read` | Configured `managed_root`. |

## Deferred Routes

None. Any future deferred route must be listed explicitly with a rationale and
must not be treated as protected until enforcement is implemented.

## Guardrails

Automated tests verify:

- Every live FastAPI route and method has exactly one inventory entry.
- Every protected route depends on `get_current_principal()`.
- Every protected route reaches a centralized authorization gate.
- Every protected route permission belongs to `KNOWN_PERMISSIONS`.
- Public and deferred routes are explicitly classified and carry no permissions.
- API modules do not import Linux modules, `executor.py`, `WorkerApplyService`,
  or `subprocess`.
- RBAC modules do not import Linux modules, `WorkerApplyService`, `FastAPI`, or
  `subprocess`.
- Approval handlers do not execute jobs or invoke command execution.
- Job handlers retain centralized authorization gates.

## Session and delegation gates

POST /auth/login verifies credentials.

- GET /auth/session requires a valid session.
- POST /auth/password requires a valid session.
- POST /auth/logout requires a valid session.
- GET /identity/administrators requires superuser.
- POST /identity/administrators requires superuser.
- PUT /identity/administrators/{identifier}/roots requires superuser.
- POST /identity/administrators/{identifier}/reset requires superuser.
- POST /identity/administrators/{identifier}/reset-restrictions requires superuser and a reason.
- GET /identity/login-evidence requires superuser. Only aggregate counts and timestamps are returned.

## Human lifecycle

POST /identity/administrators/{identifier}/lifecycle/{action} requires the superuser.
- GET /identity/end-users requires `human.read`, `entitlement.read`
- POST /identity/end-users requires `human.create`
- POST /identity/end-users/{identifier}/enrollment-policy requires `human.update`
- PATCH /identity/end-users/{identifier} requires `human.update` for display name changes
- POST /identity/end-users/{identifier}/lifecycle/{action} requires `human.lifecycle`, `entitlement.manage`
- POST /identity/end-users/{identifier}/reset-restrictions requires `human.reset_password` in the selected root and a reason.
- POST /identity/end-users/{identifier}/reset requires `human.reset_password`
- POST /identity/end-users/{identifier}/entitlements requires `entitlement.manage`
- POST /identity/end-users/{identifier}/entitlements/{grant_id}/{action} requires `entitlement.manage`

## End-user portal

All routes require an active portal session and server-resolved root membership. Writes require CSRF validation and ownership of the specified entitlement.

- GET `/api/portal/me`
- POST `/api/portal/targets/{identifier}/keys`
- POST `/api/portal/targets/{identifier}/keys/validate`
- POST `/api/portal/targets/{identifier}/keys/import`
- POST `/api/portal/targets/{identifier}/keys/{key_id}/download`
- POST `/api/portal/targets/{identifier}/keys/{key_id}/revoke`

## Access request foundation

All routes below require a selected administrator root. The following root-wide bundle applies to /access-requests routes only. Access Overview and request approval use their own checks.
`human.read`, `human.create`, `entitlement.read`, `entitlement.manage`, `principal.read`, `access_role.read`, `folder.read`, `grant.read`, `job.create`, `principal.create`, `access_role.create`, `access_role.assign_member`, `folder.create`, `grant.create`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/access-overview` | Read root-scoped end-user access, credential metadata and job progress. Requires `human.read`, `entitlement.read`, `principal.read`, `access_role.read`, `folder.read`, `grant.read`, `effective_access.read`, `authorized_key.read` and `job.read`. |
| GET, POST | `/access-requests` | List own drafts and cancellations or create a draft |
| GET | `/access-requests/options` | Active resources and current defaults |
| PUT | `/access-requests/defaults` | Replace root policy with version check. Also requires `root.configure` |
| GET, PUT | `/access-requests/{identifier}` | Inspect or replace own draft |
| GET, POST | `/jobs/{job_id}/request-approval` | Review and decide a complete onboarding plan. Requires `job.read` and `job.approve` for the root and all represented scopes. |
| POST | `/access-requests/{identifier}/submit` | Persist reviewed desired state and job. Requires reconcile plan read and grant disable for expiring grants |
| POST | `/access-requests/{identifier}/preview` | Re-evaluate dependencies and access |
| POST | `/access-requests/{identifier}/cancel` | Close a draft permanently |

- GET /ownership requires the access overview permissions.
- PUT /ownership/teams and POST /ownership/transfers require `root.configure`.

- GET /resource-health and POST /resource-health/refresh require access overview permissions, `drift.read` and `inventory.read`.

- GET /findings and GET /findings/{identifier} require overview permissions, `drift.read` and `inventory.read`. POST /findings/{identifier} also requires `root.configure`.

All repair endpoints require the findings read bundle. POST /findings/{identifier}/verify and POST /resource-health/refresh also require `filesystem_access.verify` because both persist observations and update findings.
POST /findings/{identifier}/preview also requires `reconcile_plan.read`. POST /findings/{identifier}/reconcile adds root configuration and job creation to preview permissions. POST /findings/{identifier}/review requires preview, root configuration and job approval across all represented scopes.

### M7.8 control center and audit links

GET /findings with overview=true uses the existing findings read permissions. Visible work additionally passes the job read checks for each represented scope. GET /audit-events retains the root audit permission and adds root-local identifiers for navigation. Each destination checks its own permissions.

## Administration evidence

GET /policies requires the same selected-root overview permissions as GET /ownership plus drift read permission.
GET /system-health requires the ownership overview permissions and `audit.read` and returns only the latest scheduled phase outcomes and job execution evidence in that root. Neither route changes configuration or grants direct access to service credentials or worker slots.
