"""Only the production PostgreSQL queue uses the restricted execution interface."""
import logging
from typing import Literal

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import Job, JobAction, WorkerSlot


def protect(db: Session) -> None:
    if db.get_bind().dialect.name != "postgresql":
        return
    if not db.scalar(text("""
        SELECT current_user = 'sftpm_worker'
          AND NOT pg_has_role(current_user, 'sftpm_execution', 'MEMBER')
          AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname='sftpm_execution'
            AND (rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls))
          AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace='sftp_access_manager'::regnamespace
            AND relname IN ('jobs','job_actions','worker_slots','execution_attempts')
            AND has_table_privilege(oid,'DELETE,TRUNCATE,TRIGGER'))
          AND NOT EXISTS (
            SELECT FROM information_schema.column_privileges
            WHERE table_schema='sftp_access_manager' AND grantee IN (current_user,'PUBLIC')
              AND ((table_name IN ('jobs','job_actions','worker_slots','execution_attempts')
                 AND privilege_type IN ('UPDATE','INSERT','DELETE')
                 AND NOT (privilege_type='UPDATE' AND (
                   (table_name IN ('jobs','job_actions') AND column_name='updated_at')
                   OR (table_name='worker_slots' AND column_name='heartbeat_at'))))))
          AND (SELECT count(*) FROM pg_trigger
            WHERE (tgrelid,tgname) IN (('sftp_access_manager.jobs'::regclass,'protect_job'),
              ('sftp_access_manager.job_actions'::regclass,'protect_action'),
              ('sftp_access_manager.execution_attempts'::regclass,'protect_attempt'),
              ('sftp_access_manager.execution_attempts'::regclass,'protect_commit'))
              AND tgenabled IN ('O','A'))=4
          AND (SELECT count(DISTINCT proname) FROM pg_proc WHERE
            pronamespace='sftp_access_manager'::regnamespace AND proowner='sftpm_execution'::regrole
            AND prosecdef AND has_function_privilege(oid,'EXECUTE')
            AND proname IN ('execution_idle','execution_claim','execution_handoff','execution_begin',
              'execution_complete','execution_fail','execution_refuse','execution_interrupt',
              'execution_summary','execution_release'))=10
    """)):
        raise RuntimeError("Execution protections missing or worker privileges unsafe")
    db.info["protected_execution"] = True


def idle(db: Session, actor: str, phase: str) -> None:
    db.execute(text("SELECT sftp_access_manager.execution_idle(:r,:actor,:phase)"),
               dict(r=db.info["root_id"], actor=actor, phase=phase))


def reserve(db: Session, slot: WorkerSlot, action: JobAction, actor: str, digest: str, host: bool) -> None:
    db.execute(text("SELECT sftp_access_manager.execution_claim(:r,:aid,:actor,:digest,:host)"),
               dict(r=db.info["root_id"], aid=action.id, actor=actor, digest=digest, host=host))
    db.refresh(slot)


def handoff(db: Session, slot: WorkerSlot) -> None:
    db.execute(text("SELECT sftp_access_manager.execution_handoff(:r,:k)"),
               dict(r=db.info["root_id"], k=slot.token))


def current(db: Session, slot: WorkerSlot) -> bool:
    """The action must be locked before comparing its approval generation."""
    return not db.info.get("protected_execution") or bool(db.scalar(text("""
        SELECT EXISTS (SELECT FROM sftp_access_manager.execution_attempts t
          JOIN sftp_access_manager.job_actions a ON a.id=t.action_id
          WHERE t.root_id=:root AND t.token=:token AND t.action_id=:aid AND t.outcome IS NULL
            AND a.authorization_generation=t.generation)
    """), dict(root=db.info["root_id"], token=slot.token, aid=slot.action_id)))


def release(db: Session, slot: WorkerSlot) -> None:
    db.execute(text("SELECT sftp_access_manager.execution_release(:r,:k)"),
               dict(r=db.info["root_id"], k=slot.token))
    db.refresh(slot)
    db.info.pop("execution_token", None)


def summarize(db: Session, job: Job) -> None:
    db.execute(text("SELECT sftp_access_manager.execution_summary(:r,:jid,:k)"),
               dict(r=db.info["root_id"], jid=job.id, k=db.info["execution_token"]))
    db.refresh(job)


def transition(db: Session, action: JobAction,
               operation: Literal["begin", "complete", "refuse", "fail", "interrupt"],
               detail: str = "") -> None:
    statements = {
        "begin": "SELECT sftp_access_manager.execution_begin(:r,:aid,:k)",
        "complete": "SELECT sftp_access_manager.execution_complete(:r,:aid,:k)",
        "fail": "SELECT sftp_access_manager.execution_fail(:r,:aid,:k,:detail)",
        "refuse": "SELECT sftp_access_manager.execution_refuse(:r,:aid,:k,:detail)",
        "interrupt": "SELECT sftp_access_manager.execution_interrupt(:r,:aid,:k,:detail)",
    }
    try:
        db.execute(text(statements[operation]), dict(r=db.info["root_id"], aid=action.id,
                                                    k=db.info["execution_token"], detail=detail))
    except DBAPIError as exc:
        # The transaction will roll back. Never log the statement, token or parameters.
        logging.error("execution_transition_rejected operation=%s sqlstate=%s",
                      operation, getattr(exc.orig, "sqlstate", "unknown"))
        raise
    db.refresh(action)
