"""Occurrence lifecycle driven by explicit root-scoped observations."""
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sftp_access_manager.core.account_retirement import AccountRetirement, verify_account_retirement
from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.health import Comparison, HealthReport
from sftp_access_manager.core.key_retirement import Retirement, verify_retirement
from sftp_access_manager.core.membership_retirement import verify_membership_retirement
from sftp_access_manager.database.models import AuditEvent, Finding, FindingEvent, Principal
from sftp_access_manager.identity.auth import now
from sftp_access_manager.identity.ownership import manages

EXCEPTIONS = {"exception_requested", "excepted"}
RANK = {"critical": 0, "high": 1, "medium": 2}


def identity(row: Comparison, rule: str) -> str:
    fields = [row.kind, row.resource_id, row.property, rule]
    return sha256(json.dumps(fields).encode()).hexdigest()


def severity(row: Comparison, rule: str) -> str:
    if rule == "coverage":
        return "medium"
    observed = row.evidence.observed if row.evidence else None
    if row.property in {"Jail metadata", "Group ID", "SELinux context"}:
        return "critical"
    if observed and row.property not in {"Account", "Group", "Directory"}:
        if set(observed) - set(row.desired):
            return "critical"
    return "high"


def event(db: Session, item: Finding, action: str, actor: Principal | None,
          reason: str = "", *, job_id: str | None = None, outcome: str | None = None,
          retirement: Retirement | AccountRetirement | None = None) -> None:
    db.flush()
    who = actor.username if actor else "scheduler"
    proof: dict[str, object] = {}
    if isinstance(retirement, AccountRetirement):
        proof = {"disable_job_id": retirement.disable, "retired_uid": retirement.uid,
                 "expiry_observation_id": retirement.observation}
    elif retirement:
        proof = {"removal_jobs": list(retirement.removals), "retired_uid": retirement.uid}
    db.add(FindingEvent(root_id=item.root_id, finding_id=item.id, version=item.version,
                        at=now(), actor=who, actor_id=actor.id if actor else None,
                        action=action, state=item.state, details={
                            **proof, "job_id": job_id, "outcome": outcome, "reason": reason, "comparison": item.comparison, "severity": item.severity,
                            "expires_at": item.expires_at.replace(tzinfo=UTC).isoformat() if item.expires_at else None,
                            "requester_id": item.requester_id, "exception_reason": item.reason,
                        }))
    if action != "observed":
        db.add(AuditEvent(actor=who, action="finding." + action, target_type="finding",
                          target_id=item.id, result="success",
                          details={**proof, "actor_id": actor.id if actor else None, "version": item.version,
                                   "state": item.state, "job_id": job_id, "reason": reason,
                                   "resource_id": item.comparison.get("resource_id"),
                                   "rule": item.rule, "coverage": item.comparison.get("coverage"),
                                   "resource_name": item.comparison.get("name"),
                                   "responsible_team": item.comparison.get("owner"),
                                   "property": item.comparison.get("property"), "outcome": outcome}))


def reset_exception(item: Finding) -> None:
    item.requester_id = item.reason = item.expires_at = None
    item.state = "open"


def exception_invalid(item: Finding, current: Comparison | None, at: datetime) -> str | None:
    if item.state not in EXCEPTIONS:
        return None
    if not item.expires_at or item.expires_at <= at:
        return "expired"
    previous = Comparison.model_validate(item.comparison)
    if (not current or current.policy_revision != previous.policy_revision or current.owner != previous.owner
            or not current.evidence or not previous.evidence
            or current.evidence.observed != previous.evidence.observed):
        return "invalidated"
    return None


def include_active(db: Session, report: HealthReport) -> HealthReport:
    report.active_findings = db.scalar(select(func.count()).select_from(Finding).where(
        Finding.root_id == db.info["root_id"], Finding.active_key.is_not(None))) or 0
    if report.active_findings and report.status in {"compliant", "empty"}:
        report.status = "incomplete"
    return report


def ingest(db: Session, report: HealthReport, actor: Principal | None,
           service: ReadOnlyManagementService | None = None) -> None:
    if report.root != db.info["root_path"]:
        raise ValueError("Observation root mismatch")
    root = db.info["root_id"]
    active = {f.identity: f for f in db.scalars(select(Finding).where(
        Finding.root_id == root, Finding.active_key.is_not(None)))}
    for row in report.checks:
        if not row.evidence:
            continue
        at = row.evidence.attempted_at.astimezone(UTC).replace(tzinfo=None)
        fresh = row.coverage == "fresh"
        for rule in ("drift", "coverage"):
            key = identity(row, rule)
            item = active.pop(key, None)
            violated = row.difference if rule == "drift" else not fresh
            if not item:
                if not violated or (rule == "drift" and not fresh):
                    continue
                previous = db.scalar(select(Finding.id).where(Finding.root_id == root,
                    Finding.identity == key).order_by(Finding.first_seen.desc()).limit(1))
                item = Finding(root_id=root, identity=key, active_key=key, previous_id=previous,
                               rule=rule, state="open", severity=severity(row, rule),
                               first_seen=at, last_seen=at, verified_at=at if fresh else None,
                               comparison=row.model_dump(mode="json"))
                db.add(item)
                event(db, item, "recurred" if previous else "opened", actor)
                continue
            prior = Comparison.model_validate(item.comparison)
            if prior.evidence and row.evidence.attempted_at <= prior.evidence.attempted_at:
                continue
            invalid = exception_invalid(item, row, now())
            action = "observed"
            if invalid:
                reset_exception(item)
                action = invalid
            job_id = outcome = None
            if item.state in {"awaiting_approval", "executing"}:
                from sftp_access_manager.core.remediation import latest
                job = latest(db, item)
                if job:
                    job_id, outcome = job.id, job.status
                # A scan started before completion cannot verify the result.
                if not job or job.status in {"pending", "running"} or at <= job.updated_at.replace(tzinfo=None):
                    item.comparison = row.model_dump(mode="json")
                    if fresh and violated:
                        item.last_seen = item.verified_at = at
                    event(db, item, "observed", actor, job_id=job_id, outcome=outcome)
                    continue
                if job.status != "succeeded":
                    item.state = "executing" if job.status == "failed" else "open"
                    item.comparison = row.model_dump(mode="json")
                    event(db, item, "observed", actor, job_id=job_id, outcome=outcome)
                    continue
                if fresh and violated:
                    item.state, outcome = "open", "still_different"
                elif fresh:
                    outcome = "verified"
                else:
                    outcome = "verification_incomplete"
            if fresh:
                item.verified_at = at
                if not violated:
                    reset_exception(item)
                    item.state, item.resolved_at, item.active_key = "resolved", at, None
                    action = "resolved"
                else:
                    item.severity = severity(row, rule)
            if violated and (fresh or rule == "coverage"):
                item.last_seen = at
            item.comparison = row.model_dump(mode="json")
            event(db, item, action, actor, job_id=job_id, outcome=outcome)
    # Removal from scope cannot verify correction of a previously observed violation.
    for item in active.values():
        if service is not None and item.rule == "coverage" and item.comparison.get("property") == "Login blocked":
            account = verify_account_retirement(db, item, service, report.evaluated_at)
            if account:
                reset_exception(item)
                item.state, item.active_key = "resolved", None
                item.verified_at = item.resolved_at = now()
                event(db, item, "resolved", actor,
                      "Reviewed account retirement verified. Host inventory confirms the name and UID are absent.",
                      job_id=account.deletion, outcome="account_coverage_retirement_verified", retirement=account)
                continue
        if service is not None and item.rule == "drift":
            membership = item.comparison.get("property") == "Roles"
            verifier = verify_membership_retirement if membership else verify_retirement
            proof = verifier(db, item, service, report.evaluated_at)
            if proof:
                reset_exception(item)
                item.state, item.active_key = "resolved", None
                item.verified_at = item.resolved_at = now()
                event(db, item, "resolved", actor, job_id=proof.deletion,
                      outcome="membership_retirement_verified" if membership else "key_retirement_verified",
                      retirement=proof)
                continue
        # A detached disabled grant is positive retirement evidence for this exact
        # coverage alert only. Never infer correction from missing inventory.
        prop = str(item.comparison.get("property", ""))
        if (item.rule == "coverage" and item.comparison.get("kind") == "end user"
                and prop.startswith("Unlinked assignment ")):
            from sftp_access_manager.database.models import Entitlement
            retired = db.scalar(select(Entitlement.id).where(
                Entitlement.id == prop.removeprefix("Unlinked assignment "),
                Entitlement.root_id == root, Entitlement.principal_id == item.comparison.get("resource_id"),
                Entitlement.target_id.is_(None), Entitlement.disabled_at.is_not(None)))
            if retired:
                reset_exception(item)
                item.state, item.resolved_at, item.active_key = "resolved", now(), None
                event(db, item, "resolved", actor, outcome="assignment_retired")
                continue
        if item.state in EXCEPTIONS:
            reset_exception(item)
            event(db, item, "invalidated", actor)
    db.flush()
    include_active(db, report)


def transition(db: Session, item: Finding, current: Comparison | None, actor: Principal,
               action: str, reason: str, expires_at: datetime | None) -> None:
    at = now()
    if not item.active_key:
        raise ValueError("Occurrence already resolved")
    invalid = exception_invalid(item, current, at)
    if invalid:
        reset_exception(item)
        event(db, item, invalid, actor)
    if action == "investigate" and item.state == "open":
        item.state = "investigating"
    elif action == "reopen" and item.state in {"investigating", "excepted"}:
        reset_exception(item)
    elif action == "reject" and item.state == "exception_requested":
        reset_exception(item)
    elif action in {"request_exception", "approve"}:
        if (item.rule != "drift" or not current or current.coverage != "fresh" or not current.difference
                or current.policy_revision != item.comparison["policy_revision"]):
            raise ValueError("Refresh and review a current difference first")
        if action == "request_exception" and item.state in {"open", "investigating"}:
            if not expires_at or not at < expires_at <= at + timedelta(days=30):
                raise ValueError("Choose an expiry within 30 days")
            item.state, item.reason = "exception_requested", reason
            item.requester_id, item.expires_at = actor.id, expires_at
        elif action == "approve" and item.state == "exception_requested" and item.requester_id:
            requester = db.get(Principal, item.requester_id)
            if not requester or requester.id == actor.id or not manages(db, requester):
                raise PermissionError("Independent active root administrator required")
            item.state = "excepted"
        else:
            raise ValueError("Review the current exception state")
    else:
        raise ValueError("Invalid transition")
    event(db, item, action, actor, reason)
