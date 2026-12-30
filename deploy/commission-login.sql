-- psql as a separate local administrator. The site login must be dedicated.
\set ON_ERROR_STOP on
BEGIN;
SELECT set_config('sftpm.installer', :'installer', true) IS NOT NULL;
SELECT set_config('sftpm.phase', :'phase', true) IS NOT NULL;
DO $guard$
DECLARE
    login_name text := current_setting('sftpm.installer');
    phase text := current_setting('sftpm.phase');
    target oid;
BEGIN
    SELECT oid INTO STRICT target FROM pg_roles WHERE rolname = login_name AND rolcanlogin;
    IF login_name !~ '^[a-z_][a-z0-9_]{0,62}$' OR login_name ~ '^(pg_|sftpm_)'
       OR login_name IN ('postgres', current_user, session_user)
       OR NOT EXISTS (SELECT FROM pg_database WHERE datname=current_database() AND datdba=target)
       OR EXISTS (SELECT FROM pg_stat_activity WHERE usesysid=target)
       OR EXISTS (SELECT FROM pg_auth_members WHERE member=target OR roleid=target)
       OR EXISTS (SELECT FROM pg_class WHERE relnamespace='sftp_access_manager'::regnamespace
                  AND relkind IN ('r','p','S','v','m','f') AND relowner <> 'sftpm_schema_owner'::regrole)
       OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname='sftpm_schema_owner' AND NOT rolcanlogin AND NOT rolsuper)
    THEN RAISE EXCEPTION 'Review dedicated deployment login, connections and ownership'; END IF;
    IF phase = 'ssh' THEN
        EXECUTE format('ALTER ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', login_name);
        IF EXISTS (SELECT FROM pg_class WHERE relnamespace='sftp_access_manager'::regnamespace
                   AND relkind IN ('r','p') AND has_table_privilege(target, oid, 'SELECT,INSERT,UPDATE,DELETE'))
           OR has_schema_privilege(target,'sftp_access_manager','USAGE,CREATE') THEN
            RAISE EXCEPTION 'Unexpected existing privileges';
        END IF;
        EXECUTE format('GRANT USAGE ON SCHEMA sftp_access_manager TO %I', login_name);
        EXECUTE format('GRANT SELECT, UPDATE(id) ON sftp_access_manager.managed_sftp_roots TO %I', login_name);
        EXECUTE format('GRANT SELECT(username,root_id) ON sftp_access_manager.users TO %I', login_name);
    ELSIF phase = 'retire' THEN
        EXECUTE format('ALTER ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL', login_name);
        EXECUTE format('REVOKE SELECT(username,root_id) ON sftp_access_manager.users FROM %I', login_name);
        EXECUTE format('REVOKE SELECT,UPDATE(id) ON sftp_access_manager.managed_sftp_roots FROM %I', login_name);
        EXECUTE format('REVOKE USAGE ON SCHEMA sftp_access_manager FROM %I', login_name);
    ELSE RAISE EXCEPTION 'Expected ssh or retire'; END IF;
END
$guard$;
COMMIT;
