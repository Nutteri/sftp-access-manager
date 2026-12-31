"""Fence execution generations without reconstructing historical attempts."""
from alembic import op
import sqlalchemy as sa

revision = "0026_execution_finality"
down_revision = "0025_dedicated_target"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_context().dialect.name != "postgresql":
        return
    op.execute(sa.text("""
    DO $check$ BEGIN
      IF EXISTS (SELECT FROM worker_slots WHERE token IS NOT NULL OR action_id IS NOT NULL)
         OR EXISTS (SELECT FROM job_actions WHERE apply_status='applying') THEN
        RAISE EXCEPTION 'Resolve outstanding execution claims before upgrading';
      END IF;
      IF EXISTS (SELECT FROM pg_roles WHERE rolname='sftpm_worker') THEN
        REVOKE UPDATE ON jobs, job_actions, worker_slots FROM sftpm_worker;
        REVOKE INSERT ON worker_slots FROM sftpm_worker;
      END IF;
    END $check$;
    ALTER TABLE job_actions ADD COLUMN authorization_generation bigint NOT NULL DEFAULT 1;
    CREATE TABLE execution_attempts (
      token text PRIMARY KEY, action_id text NOT NULL REFERENCES job_actions(id),
      root_id text NOT NULL REFERENCES managed_sftp_roots(id),
      generation bigint NOT NULL, attempt_no bigint NOT NULL CHECK (attempt_no > 0),
      instance text NOT NULL, claim_tx bigint NOT NULL, claimed_at timestamptz NOT NULL,
      started_at timestamptz, finished_at timestamptz,
      outcome text CHECK (outcome IN ('applied','failed','refused','interrupted','withdrawn')),
      CHECK ((finished_at IS NULL) = (outcome IS NULL)),
      UNIQUE(action_id,generation), UNIQUE(action_id,attempt_no)
    );
    CREATE UNIQUE INDEX one_active_execution ON execution_attempts(root_id) WHERE outcome IS NULL;
    CREATE FUNCTION protect_execution_history() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $guard$
    BEGIN
      IF TG_TABLE_NAME = 'execution_attempts' THEN
        IF OLD.outcome IS NOT NULL OR TG_OP='DELETE'
          OR (to_jsonb(NEW) - ARRAY['started_at','finished_at','outcome'])
             IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['started_at','finished_at','outcome'])
          OR (OLD.started_at IS NOT NULL AND NEW.started_at IS DISTINCT FROM OLD.started_at)
        THEN RAISE EXCEPTION 'Immutable execution attempt'; END IF;
      ELSIF TG_TABLE_NAME = 'jobs' THEN
        IF OLD.status IN ('succeeded','cancelled','rejected','retired') AND NEW.status<>OLD.status
        THEN RAISE EXCEPTION 'Final job cannot reopen'; END IF;
      ELSE
        IF NEW.execution_attempts < OLD.execution_attempts
           OR NEW.authorization_generation <> OLD.authorization_generation
           OR (OLD.lifecycle_closed AND NOT NEW.lifecycle_closed)
           OR ((OLD.lifecycle_closed OR OLD.apply_status IN ('applied','cancelled','retired','rejected'))
             AND (to_jsonb(OLD) - ARRAY['updated_at','lifecycle_closed'])
                 IS DISTINCT FROM (to_jsonb(NEW) - ARRAY['updated_at','lifecycle_closed']))
        THEN RAISE EXCEPTION 'Protected execution history'; END IF;
        IF NEW.apply_status='approved' AND NEW.approved
           AND (OLD.apply_status<>'approved' OR NEW.approved_at IS DISTINCT FROM OLD.approved_at)
        THEN NEW.authorization_generation := OLD.authorization_generation + 1; END IF;
      END IF;
      RETURN NEW;
    END $guard$;
    CREATE TRIGGER protect_action BEFORE UPDATE ON job_actions
      FOR EACH ROW EXECUTE FUNCTION protect_execution_history();
    CREATE TRIGGER protect_job BEFORE UPDATE ON jobs
      FOR EACH ROW EXECUTE FUNCTION protect_execution_history();
    CREATE TRIGGER protect_attempt BEFORE UPDATE OR DELETE ON execution_attempts
      FOR EACH ROW EXECUTE FUNCTION protect_execution_history();
    """))


def downgrade() -> None:
    if op.get_context().dialect.name == "postgresql":
        raise RuntimeError("Restore a verified pre-upgrade backup. Execution history cannot be discarded.")
