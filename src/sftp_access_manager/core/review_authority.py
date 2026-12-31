"""Root-local submission evidence and independent execution authorization."""
from hashlib import sha256
import json

from sqlalchemy import event, select, text
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import AdministratorRoot, AuditEvent, Job, JobAction, Principal
from sftp_access_manager.database.models.ownership import Member, Team
from sftp_access_manager.database.repositories import AdministrativeRoleAssignmentRepository
from sftp_access_manager.identity.ownership import OwnershipDenied
from sftp_access_manager.identity.reconciliation import WORKFLOWS, require_job_accounts
from sftp_access_manager.rbac.authorization import AuthorizationService
from sftp_access_manager.rbac.permissions import JOB_APPROVE, JOB_REAPPROVE, ROOT_CONFIGURE


class ReviewDenied(ValueError):
    pass


def digest(value: object) -> str:
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def authority(db: Session, identifier: str, permission: str | None = None) -> str:
    actor = db.get(Principal, identifier)
    root, path = db.info["root_id"], db.info["root_path"]
    repo = AdministrativeRoleAssignmentRepository(db)
    service = AuthorizationService(repo)
    if (not actor or not actor.is_active or actor.deleted_at or not db.get(AdministratorRoot, (identifier, root))
            or permission and not service.can(actor, permission, path).allowed):
        raise ReviewDenied("Administrator authority changed")
    roles = sorted((a.id, a.role_id, sorted(p.permission_id for p in a.role.role_permissions))
                   for a in repo.list_for_principal(identifier, active_only=True)
                   if a.scope.scope_value == path and a.role.is_active)
    if not roles:
        raise ReviewDenied("No active role in this root")
    teams = sorted(db.scalars(select(Member.team_id).where(Member.root_id == root, Member.principal_id == identifier)))
    ownership = []
    if not permission and not service.can(actor, ROOT_CONFIGURE, path).allowed:
        # A first team or transfer can narrow a delegated submitter's authority.
        transfers = db.scalars(select(AuditEvent).where(AuditEvent.root_id == root,
                                AuditEvent.action == "ownership.approve"))
        ownership = [bool(db.scalar(select(Team.id).where(Team.root_id == root).limit(1))),
                     sorted(row.id for row in transfers if row.details.get("source") in teams
                            or row.details.get("destination") in teams)]
    return digest([root, identifier, roles, teams, ownership])


def plan_digest(db: Session, job: Job) -> str:
    payload = dict(job.payload)
    payload.pop("submission_digest", None)
    payload.pop("review_digest", None)
    if payload.get("workflow") == "finding_repair":
        payload.pop("reviewer", None)
        payload.pop("reviewer_id", None)
    records = [(a.id, a.action_index, a.action_kind, a.canonical_action_kind, a.action, a.planned_action_hash,
                a.managed_root, a.resource_scope, a.resource_type, a.resource_id, a.approval_required)
               for a in db.scalars(select(JobAction).where(JobAction.job_id == job.id)
                                   .order_by(JobAction.action_index, JobAction.id))]
    return digest([job.root_id, job.id, job.kind, job.dry_run, payload, records])


def capture(db: Session, actor: Principal) -> None:
    """Snapshot after the final flush, including resources created by onboarding."""
    db.info["review_actor"] = actor
    jobs: list[Job] = []

    @event.listens_for(db, "before_flush")
    def collect(session: Session, context: object, instances: object) -> None:
        jobs.extend(row for row in session.new if isinstance(row, Job))

    @event.listens_for(db, "before_commit")
    def seal(session: Session) -> None:
        if session.in_nested_transaction():
            return
        session.flush()
        for job in jobs:
            if job in session and not job.dry_run and job.kind == "reconcile":
                stamp_submission(session, job, actor)
        jobs.clear()


def stamp_submission(db: Session, job: Job, actor: Principal) -> None:
    require_job_accounts(db, actor, job)
    job.result = {**job.result, "submission": {"principal_id": actor.id,
                  "authority": authority(db, actor.id), "plan": plan_digest(db, job)}}
    job.payload = {**job.payload, "submission_digest": digest(job.result["submission"])}


def stamp_external(db: Session, job: Job, source: str) -> None:
    job.result = {**job.result, "submission": {"principal_id": None, "source": source, "plan": plan_digest(db, job)}}


def validate_submission(db: Session, job: Job, reviewer_id: str) -> str:
    submission = job.result.get("submission")
    if not isinstance(submission, dict):
        raise ReviewDenied("Missing submission evidence. Cancel and regenerate this plan")
    requester = submission.get("principal_id")
    if requester is not None or "submission_digest" in job.payload:
        if job.payload.get("submission_digest") != digest(submission) or not isinstance(requester, str):
            raise ReviewDenied("Submission evidence changed")
    if requester == reviewer_id:
        raise ReviewDenied("A different administrator must approve this work")
    if (job.root_id != db.info["root_id"] or submission.get("plan") != plan_digest(db, job)
            or (requester is not None and submission.get("authority") != authority(db, requester))
            or (requester is None and submission.get("source") not in {"portal", "scheduler"})):
        raise ReviewDenied("Submission or authority changed. Regenerate this plan")
    if job.payload.get("cutoff_policy"):
        from sftp_access_manager.core.grant_cutoff import check_impact
        try:
            check_impact(db, job, requester)
        except (ValueError, KeyError, TypeError) as exc:
            raise ReviewDenied("Withdrawal impact changed. Review current access") from exc
    if job.payload.get("workflow") in WORKFLOWS:
        actor = db.get(Principal, requester) if isinstance(requester, str) else None
        if not actor:
            raise ReviewDenied("Missing reconciliation requester")
        try:
            require_job_accounts(db, actor, job)
        except OwnershipDenied as exc:
            raise ReviewDenied("Reconciliation authority changed. Regenerate this plan") from exc
    return str(submission["plan"])


def attest(db: Session, job: Job, actions: list[JobAction], actor: Principal, retry: bool = False) -> None:
    if job.payload.get("operation") == "portal_key":
        from sftp_access_manager.core.apply import deserialize_planned_action
        from sftp_access_manager.core.individual_key_guard import individual_key_refusal
        for action in actions:
            if action.canonical_action_kind == "sync_authorized_keys":
                refusal = individual_key_refusal(db, deserialize_planned_action(action.action), job.id)
                if refusal:
                    raise ReviewDenied(refusal)
    plan = validate_submission(db, job, actor.id)
    permission = JOB_REAPPROVE if retry else JOB_APPROVE
    evidence = dict(principal_id=actor.id, plan=plan, permission=permission,
                    authority=authority(db, actor.id, permission))
    previous = job.result.get("reviews", {})
    if not isinstance(previous, dict) or ((previous or "review_digest" in job.payload)
            and job.payload.get("review_digest") != digest([job.result["submission"], previous])):
        raise ReviewDenied("Prior approval evidence changed")
    reviews = dict(previous)
    for action in actions:
        reviews[action.id] = evidence
    job.result = {**job.result, "reviews": reviews}
    # The worker can update results, but only the API can update the approved payload.
    job.payload = {**job.payload, "review_digest": digest([job.result["submission"], reviews])}
    db.add(AuditEvent(actor=actor.username, action="job.independent_review", target_type="job",
                      target_id=job.id, result="success", details={**evidence,
                      "requester_id": job.result["submission"]["principal_id"], "actions":[a.id for a in actions]}))


def verify(db: Session, job: Job, action: JobAction) -> None:
    if not action.approved:
        return  # Unapproved execution requires the separate expiry policy.
    if (action.approved_by in {"portal-enrollment-policy", "portal-removal-policy"}
            and job.payload.get("operation") == "portal_key" and action.action_kind in
            {"sync_authorized_keys", "remove_authorized_key"} and not job.result.get("reviews")
            and "review_digest" not in job.payload):
        return  # The individual key guard checks the policy and exact key.
    if db.get_bind().dialect.name == "postgresql" and not db.scalar(
            text("SELECT pg_try_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": "ownership:" + db.info["root_id"]}):
        raise ReviewDenied("Authority change in progress")
    reviews = job.result.get("reviews")
    if (not isinstance(reviews, dict)
            or job.payload.get("review_digest") != digest([job.result.get("submission"), reviews])):
        raise ReviewDenied("Review evidence changed")
    evidence = reviews.get(action.id)
    if not isinstance(evidence, dict) or evidence.get("permission") not in {JOB_APPROVE, JOB_REAPPROVE}:
        raise ReviewDenied("Missing independent approval")
    reviewer = db.get(Principal, evidence["principal_id"])
    if (not reviewer or reviewer.username != action.approved_by
            or evidence["plan"] != validate_submission(db, job, reviewer.id)
            or evidence["authority"] != authority(db, reviewer.id, evidence["permission"])):
        raise ReviewDenied("Review authority changed. Independent review required")
