-- Apply once as database administrator in a transaction after migration 0026.
-- Existing role names abort setup. Set login passwords separately via secure prompts.
CREATE ROLE sftpm_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE sftpm_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
ALTER ROLE sftpm_api SET search_path = sftp_access_manager, pg_catalog;
ALTER ROLE sftpm_worker SET search_path = sftp_access_manager, pg_catalog;
GRANT USAGE ON SCHEMA sftp_access_manager TO sftpm_api, sftpm_worker;
GRANT SELECT ON sftp_access_manager.managed_sftp_roots TO sftpm_api, sftpm_worker;
GRANT SELECT ON sftp_access_manager.administrative_roles,
    sftp_access_manager.administrative_permissions,
    sftp_access_manager.administrative_role_permissions,
    sftp_access_manager.administrative_scopes TO sftpm_api;
GRANT SELECT, INSERT, UPDATE ON sftp_access_manager.health_snapshots TO sftpm_api;
GRANT SELECT, INSERT, UPDATE ON sftp_access_manager.resource_responsibilities TO sftpm_api;
GRANT SELECT, INSERT ON sftp_access_manager.ownership_teams TO sftpm_api;
GRANT SELECT, INSERT, DELETE ON sftp_access_manager.ownership_members TO sftpm_api;
GRANT SELECT, INSERT ON sftp_access_manager.key_reservations TO sftpm_api;
GRANT SELECT, INSERT, UPDATE ON sftp_access_manager.login_denials TO sftpm_api;
GRANT SELECT, INSERT ON sftp_access_manager.audit_events TO sftpm_api;
GRANT SELECT, INSERT, UPDATE ON sftp_access_manager.access_requests,
    sftp_access_manager.onboarding_defaults TO sftpm_api;
GRANT SELECT, INSERT, UPDATE ON sftp_access_manager.jobs,
    sftp_access_manager.job_actions TO sftpm_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    sftp_access_manager.users, sftp_access_manager.roles, sftp_access_manager.folders,
    sftp_access_manager.user_roles,
    sftp_access_manager.principals, sftp_access_manager.administrator_roots,
    sftp_access_manager.end_user_roots, sftp_access_manager.password_credentials,
    sftp_access_manager.login_sessions, sftp_access_manager.entitlements,
    sftp_access_manager.administrative_role_assignments, sftp_access_manager.permission_grants,
    sftp_access_manager.inbound_authorized_keys, sftp_access_manager.service_account_identity_keys,
    sftp_access_manager.portal_credentials TO sftpm_api;

GRANT SELECT, INSERT, UPDATE ON sftp_access_manager.findings TO sftpm_api;
GRANT SELECT, INSERT ON sftp_access_manager.finding_events TO sftpm_api;
