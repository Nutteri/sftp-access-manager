-- Apply after revision 0014 and runtime-roles.sql. No approval or payload writes.
GRANT SELECT, INSERT, UPDATE ON sftp_access_manager.worker_slots TO sftpm_worker;
GRANT SELECT ON sftp_access_manager.jobs, sftp_access_manager.job_actions,
    sftp_access_manager.roles, sftp_access_manager.folders, sftp_access_manager.permission_grants,
    sftp_access_manager.users, sftp_access_manager.user_roles, sftp_access_manager.entitlements,
    sftp_access_manager.principals, sftp_access_manager.end_user_roots,
    sftp_access_manager.inbound_authorized_keys, sftp_access_manager.service_account_identity_keys TO sftpm_worker;
GRANT SELECT (key_id, root_id, host, port, job_id, removal_job_id, issued_at, expires_at,
              downloaded_at, revoked_at, origin) ON sftp_access_manager.portal_credentials TO sftpm_worker;
GRANT SELECT, INSERT ON sftp_access_manager.audit_events TO sftpm_worker;
GRANT UPDATE (status, error, result, updated_at) ON sftp_access_manager.jobs TO sftpm_worker;
GRANT UPDATE (apply_status, applied_at, applied_by, apply_error, execution_attempts, lifecycle_closed,
              updated_at) ON sftp_access_manager.job_actions TO sftpm_worker;
GRANT UPDATE (retired) ON sftp_access_manager.folders TO sftpm_worker;
GRANT UPDATE (managed_gid, retired) ON sftp_access_manager.roles TO sftpm_worker;
-- FOR UPDATE requires UPDATE privilege on at least one column.
GRANT UPDATE (updated_at) ON sftp_access_manager.roles, sftp_access_manager.folders,
    sftp_access_manager.inbound_authorized_keys TO sftpm_worker;
GRANT UPDATE (enabled, suspended, expires_on, updated_at) ON sftp_access_manager.users TO sftpm_worker;
GRANT UPDATE (target_id, disabled_at, updated_at) ON sftp_access_manager.entitlements TO sftpm_worker;
GRANT DELETE ON sftp_access_manager.users, sftp_access_manager.user_roles,
    sftp_access_manager.inbound_authorized_keys, sftp_access_manager.portal_credentials,
    sftp_access_manager.service_account_identity_keys TO sftpm_worker;

-- M7.5 read-only checks of current evidence and administrative authorization.
GRANT SELECT ON sftp_access_manager.findings, sftp_access_manager.health_snapshots,
    sftp_access_manager.resource_responsibilities, sftp_access_manager.ownership_teams,
    sftp_access_manager.ownership_members,
    sftp_access_manager.administrative_roles, sftp_access_manager.administrative_permissions,
    sftp_access_manager.administrative_role_permissions, sftp_access_manager.administrative_scopes,
    sftp_access_manager.administrative_role_assignments, sftp_access_manager.administrator_roots TO sftpm_worker;
