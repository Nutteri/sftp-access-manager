-- Apply as database administrator inside one transaction after revision 0026.
-- The worker can take row locks but cannot directly write execution state.
REVOKE INSERT, UPDATE ON sftp_access_manager.worker_slots FROM sftpm_worker;
REVOKE UPDATE ON sftp_access_manager.jobs, sftp_access_manager.job_actions FROM sftpm_worker;
GRANT SELECT, UPDATE (heartbeat_at) ON sftp_access_manager.worker_slots TO sftpm_worker;
GRANT UPDATE (updated_at) ON sftp_access_manager.jobs, sftp_access_manager.job_actions TO sftpm_worker;

CREATE ROLE sftpm_execution NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT USAGE, CREATE ON SCHEMA sftp_access_manager TO sftpm_execution;
GRANT SELECT ON sftp_access_manager.managed_sftp_roots, sftp_access_manager.jobs,
    sftp_access_manager.job_actions TO sftpm_execution;
GRANT SELECT, INSERT, UPDATE ON sftp_access_manager.worker_slots TO sftpm_execution;
GRANT SELECT, INSERT, UPDATE (started_at, finished_at, outcome)
    ON sftp_access_manager.execution_attempts TO sftpm_execution;
GRANT UPDATE (status,error,result,updated_at) ON sftp_access_manager.jobs TO sftpm_execution;
GRANT UPDATE (apply_status, applied_at, applied_by, apply_error, execution_attempts,
    lifecycle_closed, updated_at) ON sftp_access_manager.job_actions TO sftpm_execution;

CREATE FUNCTION sftp_access_manager.execution_idle(r text, actor text, phase text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, sftp_access_manager, pg_temp AS $body$
BEGIN
  IF phase NOT IN ('idle','disabled','stopped') THEN RAISE EXCEPTION 'Invalid idle phase'; END IF;
  INSERT INTO worker_slots(root_id,instance,heartbeat_at,state)
    VALUES(r, actor, timezone('UTC',clock_timestamp()),phase)
    ON CONFLICT(root_id) DO UPDATE SET instance=actor, heartbeat_at=excluded.heartbeat_at,state=phase
    WHERE worker_slots.token IS NULL;
END;
$body$;
ALTER FUNCTION sftp_access_manager.execution_idle(text, text, text) OWNER TO sftpm_execution;
REVOKE ALL ON FUNCTION sftp_access_manager.execution_idle(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sftp_access_manager.execution_idle(text, text, text) TO sftpm_worker;

CREATE FUNCTION sftp_access_manager.execution_claim(r text, aid text, actor text, fingerprint text, handoff boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, sftp_access_manager, pg_temp AS $body$
DECLARE a job_actions; j jobs; k text := gen_random_uuid()::text;
BEGIN
  PERFORM FROM worker_slots WHERE root_id=r AND token IS NULL FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Root unavailable'; END IF;
  SELECT * INTO STRICT a FROM job_actions WHERE id=aid AND approval_required AND NOT lifecycle_closed FOR UPDATE;
  SELECT * INTO STRICT j FROM jobs WHERE id=a.job_id AND root_id=r AND kind='reconcile'
    AND NOT dry_run AND status IN ('failed','pending','running') FOR UPDATE;
  IF NOT EXISTS (SELECT FROM managed_sftp_roots WHERE id=r AND path=j.payload->>'managed_root'
                 AND (a.managed_root IS NULL OR path=a.managed_root))
     OR EXISTS (SELECT FROM job_actions WHERE job_id=j.id AND action_index<a.action_index AND apply_status<>'applied')
     OR ((a.apply_status='approved' AND a.approved AND a.approved_by IS NOT NULL AND a.approved_at IS NOT NULL)
       OR (a.apply_status='pending' AND NOT a.approved AND a.execution_attempts=0 AND j.status='pending'
           AND j.payload->>'expiry_policy'='remove-v1' AND a.action_kind IN
           ('remove_authorized_key','remove_acl','remove_default_acl','terminate_sftp_sessions','verify_grant_access'))) IS NOT TRUE
  THEN RAISE EXCEPTION 'Ineligible execution'; END IF;
  INSERT INTO execution_attempts(token,action_id,root_id,generation,attempt_no,instance,claim_tx,claimed_at)
    VALUES(k,aid,r,a.authorization_generation,
      greatest(a.execution_attempts,coalesce((SELECT max(attempt_no) FROM execution_attempts WHERE action_id=aid),0))+1,
      actor,txid_current(),clock_timestamp());
  UPDATE worker_slots SET instance=actor,heartbeat_at=timezone('UTC',clock_timestamp()),token=k,action_id=aid,
    action_hash=fingerprint,claimed_at=timezone('UTC',clock_timestamp()),
    state=CASE WHEN handoff THEN 'host_pending' ELSE 'claimed' END WHERE root_id=r;
END;
$body$;
ALTER FUNCTION sftp_access_manager.execution_claim(text, text, text, text, boolean) OWNER TO sftpm_execution;
REVOKE ALL ON FUNCTION sftp_access_manager.execution_claim(text, text, text, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sftp_access_manager.execution_claim(text, text, text, text, boolean) TO sftpm_worker;

CREATE FUNCTION sftp_access_manager.execution_handoff(r text, k text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, sftp_access_manager, pg_temp AS $body$
BEGIN
  UPDATE worker_slots SET state='host_started' WHERE root_id=r AND token=k AND state='host_pending';
  IF NOT FOUND THEN RAISE EXCEPTION 'Invalid helper handoff'; END IF;
END;
$body$;
ALTER FUNCTION sftp_access_manager.execution_handoff(text, text) OWNER TO sftpm_execution;
REVOKE ALL ON FUNCTION sftp_access_manager.execution_handoff(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sftp_access_manager.execution_handoff(text, text) TO sftpm_worker;

CREATE FUNCTION sftp_access_manager.execution_begin(r text, aid text, k text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, sftp_access_manager, pg_temp AS $body$
BEGIN
  PERFORM FROM worker_slots WHERE root_id=r AND action_id=aid AND token=k
    AND state IN ('claimed','host_started') FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Invalid execution slot'; END IF;
  UPDATE execution_attempts SET started_at=clock_timestamp()
    WHERE token=k AND root_id=r AND action_id=aid AND outcome IS NULL AND started_at IS NULL
      AND claim_tx<>txid_current();
  IF NOT FOUND THEN RAISE EXCEPTION 'Missing committed execution reservation'; END IF;
  UPDATE job_actions a SET apply_status='applying', applied_by=t.instance, apply_error=NULL,
    execution_attempts=execution_attempts+1,updated_at=timezone('UTC',clock_timestamp())
    FROM execution_attempts t, jobs j WHERE a.id=aid AND t.token=k AND a.authorization_generation=t.generation
      AND j.id=a.job_id AND j.root_id=r AND j.status IN ('pending','running','failed')
      AND a.apply_status IN ('approved','pending') AND NOT a.lifecycle_closed;
  IF NOT FOUND THEN RAISE EXCEPTION 'Stale execution authorization'; END IF;
END;
$body$;
ALTER FUNCTION sftp_access_manager.execution_begin(text, text, text) OWNER TO sftpm_execution;
REVOKE ALL ON FUNCTION sftp_access_manager.execution_begin(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sftp_access_manager.execution_begin(text, text, text) TO sftpm_worker;

CREATE FUNCTION sftp_access_manager.execution_complete(r text, aid text, k text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, sftp_access_manager, pg_temp AS $body$
BEGIN
  PERFORM FROM worker_slots WHERE root_id=r AND token=k AND action_id=aid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'No matching claim'; END IF;
  UPDATE job_actions a SET apply_status='applied',applied_by=t.instance,
    applied_at=timezone('UTC',clock_timestamp()),updated_at=timezone('UTC',clock_timestamp()),
    apply_error=NULL,
    lifecycle_closed=(a.action_kind IN ('delete_group','retire_folder','enable_user','set_user_expiry'))
    FROM execution_attempts t WHERE t.token=k AND t.root_id=r AND t.action_id=aid AND t.outcome IS NULL
      AND t.generation=a.authorization_generation AND a.id=aid AND NOT a.lifecycle_closed
      AND a.apply_status IN ('applying') AND t.claim_tx<>txid_current()
      AND (t.started_at IS NOT NULL)=(a.apply_status='applying');
  IF NOT FOUND THEN RAISE EXCEPTION 'Invalid execution outcome'; END IF;
  UPDATE job_actions old SET lifecycle_closed=true FROM job_actions current_action,jobs j
    WHERE current_action.id=aid AND current_action.action_kind='enable_user'
      AND old.resource_id=current_action.resource_id AND old.action_kind IN ('disable_user','suspend_user')
      AND old.apply_status='applied' AND NOT old.lifecycle_closed AND j.id=old.job_id AND j.root_id=r;
  UPDATE execution_attempts SET finished_at=clock_timestamp(),outcome='applied' WHERE token=k;
END;
$body$;
ALTER FUNCTION sftp_access_manager.execution_complete(text, text, text) OWNER TO sftpm_execution;
REVOKE ALL ON FUNCTION sftp_access_manager.execution_complete(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sftp_access_manager.execution_complete(text, text, text) TO sftpm_worker;

CREATE FUNCTION sftp_access_manager.execution_fail(r text, aid text, k text, detail text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, sftp_access_manager, pg_temp AS $body$
BEGIN
  PERFORM FROM worker_slots WHERE root_id=r AND token=k AND action_id=aid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'No matching claim'; END IF;
  UPDATE job_actions a SET apply_status='failed',applied_by=t.instance,
    applied_at=timezone('UTC',clock_timestamp()),updated_at=timezone('UTC',clock_timestamp()),
    apply_error=left(detail,2048)
    FROM execution_attempts t WHERE t.token=k AND t.root_id=r AND t.action_id=aid AND t.outcome IS NULL
      AND t.generation=a.authorization_generation AND a.id=aid AND NOT a.lifecycle_closed
      AND a.apply_status IN ('applying') AND t.claim_tx<>txid_current()
      AND (t.started_at IS NOT NULL)=(a.apply_status='applying');
  IF NOT FOUND THEN RAISE EXCEPTION 'Invalid execution outcome'; END IF;
  UPDATE execution_attempts SET finished_at=clock_timestamp(),outcome='failed' WHERE token=k;
END;
$body$;
ALTER FUNCTION sftp_access_manager.execution_fail(text, text, text, text) OWNER TO sftpm_execution;
REVOKE ALL ON FUNCTION sftp_access_manager.execution_fail(text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sftp_access_manager.execution_fail(text, text, text, text) TO sftpm_worker;

CREATE FUNCTION sftp_access_manager.execution_refuse(r text, aid text, k text, detail text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, sftp_access_manager, pg_temp AS $body$
BEGIN
  PERFORM FROM worker_slots WHERE root_id=r AND token=k AND action_id=aid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'No matching claim'; END IF;
  UPDATE job_actions a SET apply_status='refused',applied_by=t.instance,
    applied_at=timezone('UTC',clock_timestamp()),updated_at=timezone('UTC',clock_timestamp()),
    apply_error=left(detail,2048)
    FROM execution_attempts t WHERE t.token=k AND t.root_id=r AND t.action_id=aid AND t.outcome IS NULL
      AND t.generation=a.authorization_generation AND a.id=aid AND NOT a.lifecycle_closed
      AND a.apply_status IN ('pending','approved','applying') AND t.claim_tx<>txid_current()
      AND (t.started_at IS NOT NULL)=(a.apply_status='applying');
  IF NOT FOUND THEN RAISE EXCEPTION 'Invalid execution outcome'; END IF;
  UPDATE execution_attempts SET finished_at=clock_timestamp(),outcome='refused' WHERE token=k;
END;
$body$;
ALTER FUNCTION sftp_access_manager.execution_refuse(text, text, text, text) OWNER TO sftpm_execution;
REVOKE ALL ON FUNCTION sftp_access_manager.execution_refuse(text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sftp_access_manager.execution_refuse(text, text, text, text) TO sftpm_worker;

CREATE FUNCTION sftp_access_manager.execution_interrupt(r text, aid text, k text, detail text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, sftp_access_manager, pg_temp AS $body$
BEGIN
  PERFORM FROM worker_slots WHERE root_id=r AND token=k AND action_id=aid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'No matching claim'; END IF;
  UPDATE job_actions a SET apply_status='failed',applied_by=t.instance,
    applied_at=timezone('UTC',clock_timestamp()),updated_at=timezone('UTC',clock_timestamp()),
    apply_error=left(detail,2048)
    FROM execution_attempts t WHERE t.token=k AND t.root_id=r AND t.action_id=aid AND t.outcome IS NULL
      AND t.generation=a.authorization_generation AND a.id=aid AND NOT a.lifecycle_closed
      AND a.apply_status IN ('pending','approved') AND t.claim_tx<>txid_current()
      AND (t.started_at IS NOT NULL)=(a.apply_status='applying');
  IF NOT FOUND THEN RAISE EXCEPTION 'Invalid execution outcome'; END IF;
  UPDATE execution_attempts SET finished_at=clock_timestamp(),outcome='interrupted' WHERE token=k;
END;
$body$;
ALTER FUNCTION sftp_access_manager.execution_interrupt(text, text, text, text) OWNER TO sftpm_execution;
REVOKE ALL ON FUNCTION sftp_access_manager.execution_interrupt(text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sftp_access_manager.execution_interrupt(text, text, text, text) TO sftpm_worker;

CREATE FUNCTION sftp_access_manager.execution_summary(r text, jid text, k text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, sftp_access_manager, pg_temp AS $body$
DECLARE states jsonb; summary text;
BEGIN
  PERFORM FROM worker_slots s JOIN job_actions a ON a.id=s.action_id JOIN execution_attempts t ON t.token=s.token
    WHERE s.root_id=r AND a.job_id=jid AND t.token=k AND t.outcome IS NOT NULL FOR UPDATE OF s;
  IF NOT FOUND THEN RAISE EXCEPTION 'No completed attempt'; END IF;
  SELECT jsonb_object_agg(id,apply_status),
    CASE WHEN bool_or(apply_status IN ('failed','refused')) THEN 'failed'
         WHEN bool_and(apply_status='applied') THEN 'succeeded' ELSE 'pending' END
    INTO states,summary FROM job_actions WHERE job_id=jid;
  UPDATE jobs SET status=summary, result=jsonb_set(result,'{action_statuses}',states),
    error=CASE WHEN summary='failed' THEN 'Review the failed or refused action before retrying' END,
    updated_at=timezone('UTC',clock_timestamp())
    WHERE id=jid AND root_id=r AND status IN ('pending','running','failed','succeeded');
  IF NOT FOUND THEN RAISE EXCEPTION 'Cannot summarize closed job'; END IF;
END;
$body$;
ALTER FUNCTION sftp_access_manager.execution_summary(text, text, text) OWNER TO sftpm_execution;
REVOKE ALL ON FUNCTION sftp_access_manager.execution_summary(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sftp_access_manager.execution_summary(text, text, text) TO sftpm_worker;

CREATE FUNCTION sftp_access_manager.execution_release(r text, k text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, sftp_access_manager, pg_temp AS $body$
DECLARE target text; final_state text;
BEGIN
  SELECT action_id INTO STRICT target FROM worker_slots WHERE root_id=r AND token=k FOR UPDATE;
  SELECT outcome INTO final_state FROM execution_attempts WHERE token=k AND root_id=r AND action_id=target;
  IF NOT FOUND THEN RAISE EXCEPTION 'Missing reservation'; END IF;
  IF final_state IS NULL THEN
    IF EXISTS (SELECT FROM job_actions a JOIN execution_attempts t ON t.action_id=a.id
        WHERE t.token=k AND a.authorization_generation=t.generation
          AND a.apply_status IN ('pending','approved','applying') AND NOT a.lifecycle_closed)
    THEN RAISE EXCEPTION 'Unresolved execution'; END IF;
    final_state := 'withdrawn';
    UPDATE execution_attempts SET finished_at=clock_timestamp(),outcome=final_state WHERE token=k;
  END IF;
  UPDATE worker_slots SET token=NULL, action_id=NULL, action_hash=NULL, claimed_at=NULL,
    state=final_state,heartbeat_at=timezone('UTC',clock_timestamp()) WHERE root_id=r;
END;
$body$;
ALTER FUNCTION sftp_access_manager.execution_release(text, text) OWNER TO sftpm_execution;
REVOKE ALL ON FUNCTION sftp_access_manager.execution_release(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sftp_access_manager.execution_release(text, text) TO sftpm_worker;
-- A transaction may commit an unstarted reservation. Once execution begins,
-- its outcome and slot release must commit together, or neither may persist.
CREATE FUNCTION sftp_access_manager.check_execution_commit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, sftp_access_manager, pg_temp AS $body$
BEGIN
  IF EXISTS (SELECT FROM execution_attempts t WHERE t.token=NEW.token AND
       ((t.started_at IS NOT NULL AND t.outcome IS NULL) OR
        (t.outcome IS NOT NULL AND EXISTS (SELECT FROM worker_slots WHERE token=t.token)))) THEN
    RAISE EXCEPTION 'Incomplete execution transaction';
  END IF;
  RETURN NULL;
END;
$body$;
ALTER FUNCTION sftp_access_manager.check_execution_commit() OWNER TO sftpm_execution;
REVOKE ALL ON FUNCTION sftp_access_manager.check_execution_commit() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER protect_commit AFTER UPDATE ON sftp_access_manager.execution_attempts
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sftp_access_manager.check_execution_commit();

GRANT SELECT (token,root_id,action_id,generation,outcome) ON sftp_access_manager.execution_attempts TO sftpm_worker;
REVOKE CREATE ON SCHEMA sftp_access_manager FROM sftpm_execution;
GRANT SELECT ON sftp_access_manager.jobs, sftp_access_manager.job_actions,
    sftp_access_manager.roles, sftp_access_manager.folders, sftp_access_manager.permission_grants,
    sftp_access_manager.users, sftp_access_manager.user_roles, sftp_access_manager.entitlements,
    sftp_access_manager.principals, sftp_access_manager.end_user_roots,
    sftp_access_manager.inbound_authorized_keys, sftp_access_manager.service_account_identity_keys TO sftpm_worker;
GRANT SELECT (key_id, root_id, host, port, job_id, removal_job_id, issued_at, expires_at,
              downloaded_at, revoked_at, origin) ON sftp_access_manager.portal_credentials TO sftpm_worker;
GRANT SELECT, INSERT ON sftp_access_manager.audit_events TO sftpm_worker;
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
