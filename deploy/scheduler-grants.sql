-- Apply once as database administrator after worker-grants.sql, in a transaction.
CREATE ROLE sftpm_scheduler LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
ALTER ROLE sftpm_scheduler SET search_path = sftp_access_manager, pg_catalog;
GRANT USAGE ON SCHEMA sftp_access_manager TO sftpm_scheduler;
GRANT SELECT ON sftp_access_manager.managed_sftp_roots, sftp_access_manager.roles,
    sftp_access_manager.folders, sftp_access_manager.users, sftp_access_manager.user_roles,
    sftp_access_manager.permission_grants, sftp_access_manager.principals,
    sftp_access_manager.end_user_roots, sftp_access_manager.entitlements,
    sftp_access_manager.inbound_authorized_keys, sftp_access_manager.service_account_identity_keys TO sftpm_scheduler;
GRANT SELECT, INSERT ON sftp_access_manager.audit_events, sftp_access_manager.jobs,
    sftp_access_manager.job_actions TO sftpm_scheduler;
GRANT UPDATE (status, error, result, logs, updated_at) ON sftp_access_manager.jobs TO sftpm_scheduler;
GRANT UPDATE (updated_at) ON sftp_access_manager.roles, sftp_access_manager.folders TO sftpm_scheduler;
GRANT UPDATE (enabled, disabled_at, disabled_by, disable_reason, expires_at, scheduled_by,
              schedule_reason, updated_at) ON sftp_access_manager.permission_grants TO sftpm_scheduler;
GRANT UPDATE (disabled_at, removal_job_id, updated_at) ON sftp_access_manager.entitlements TO sftpm_scheduler;
GRANT UPDATE (enabled, updated_at) ON sftp_access_manager.inbound_authorized_keys TO sftpm_scheduler;
GRANT SELECT (key_id, root_id, host, port, job_id, removal_job_id, issued_at, expires_at,
              downloaded_at, revoked_at, origin), UPDATE (sealed, revoked_at, removal_job_id)
    ON sftp_access_manager.portal_credentials TO sftpm_scheduler;

-- The ORM inserts approval defaults explicitly. Enforce those defaults on the server too.
CREATE FUNCTION sftp_access_manager.scheduler_review_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.approved OR NOT NEW.approval_required OR NEW.approved_by IS NOT NULL
       OR NEW.approved_at IS NOT NULL OR NEW.approval_reason IS NOT NULL
       OR NEW.apply_status <> 'pending' OR NEW.execution_attempts <> 0 OR NEW.lifecycle_closed
       OR NEW.applied_at IS NOT NULL OR NEW.applied_by IS NOT NULL THEN
        RAISE EXCEPTION 'Scheduled actions require independent approval';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER scheduler_review_only BEFORE INSERT ON sftp_access_manager.job_actions
    FOR EACH ROW WHEN (current_user = 'sftpm_scheduler')
    EXECUTE FUNCTION sftp_access_manager.scheduler_review_only();

GRANT SELECT, INSERT, UPDATE (active_key, severity, state, last_seen, verified_at, resolved_at,
    comparison, requester_id, expires_at, reason, version) ON sftp_access_manager.findings TO sftpm_scheduler;
GRANT SELECT, INSERT ON sftp_access_manager.finding_events TO sftpm_scheduler;
GRANT SELECT, INSERT, UPDATE ON sftp_access_manager.health_snapshots TO sftpm_scheduler;
GRANT SELECT ON sftp_access_manager.resource_responsibilities, sftp_access_manager.ownership_teams, sftp_access_manager.ownership_members, sftp_access_manager.administrator_roots TO sftpm_scheduler;

-- Scans may clear an expired or invalid exception, never grant or extend one.
CREATE FUNCTION sftp_access_manager.scheduler_observation_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_TABLE_NAME = 'finding_events' THEN
        IF NEW.actor_id IS NOT NULL OR NEW.actor <> 'scheduler'
            OR NEW.action NOT IN ('opened','recurred','observed','resolved','expired','invalidated') THEN
            RAISE EXCEPTION 'Only observation events allowed';
        END IF;
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'open' OR NEW.requester_id IS NOT NULL
            OR NEW.expires_at IS NOT NULL OR NEW.reason IS NOT NULL THEN
            RAISE EXCEPTION 'Only open findings allowed';
        END IF;
    ELSIF (NEW.state IS DISTINCT FROM OLD.state AND NEW.state NOT IN ('open','resolved'))
        OR (NEW.requester_id IS NOT NULL AND NEW.requester_id IS DISTINCT FROM OLD.requester_id)
        OR (NEW.expires_at IS NOT NULL AND NEW.expires_at IS DISTINCT FROM OLD.expires_at)
        OR (NEW.reason IS NOT NULL AND NEW.reason IS DISTINCT FROM OLD.reason) THEN
        RAISE EXCEPTION 'Scheduler cannot make exception decisions';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER scheduler_observation_only BEFORE INSERT OR UPDATE ON sftp_access_manager.findings
    FOR EACH ROW WHEN (current_user = 'sftpm_scheduler')
    EXECUTE FUNCTION sftp_access_manager.scheduler_observation_only();
CREATE TRIGGER scheduler_observation_event BEFORE INSERT ON sftp_access_manager.finding_events
    FOR EACH ROW WHEN (current_user = 'sftpm_scheduler')
    EXECUTE FUNCTION sftp_access_manager.scheduler_observation_only();
