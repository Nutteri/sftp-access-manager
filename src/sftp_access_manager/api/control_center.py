"""Selected-root attention counts and links. Keep action payloads out of summaries."""
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.api.administration import CERTIFICATE_DAYS, KEY_DAYS, REVIEW_HOURS
from sftp_access_manager.core.certificate_inventory import SERVICES, Certificate, CertificateInventory
from sftp_access_manager.core.findings import RANK
from sftp_access_manager.core.health import Comparison
from sftp_access_manager.database.models import Entitlement, FindingEvent, InboundAuthorizedKey, Job, JobAction, Principal
from sftp_access_manager.database.models.ssh_key import PortalCredential


class Work(BaseModel):
    id: str
    label: str
    state: str
    created_at: datetime
    finding_id: str | None
    mine: bool


def attention(db: Session, actor: Principal) -> list[Work]:
    from sftp_access_manager.api.app import require_job_read

    items = []
    jobs = db.scalars(select(Job).where(Job.root_id == db.info["root_id"], Job.dry_run.is_(False),
                      Job.status.in_(("pending", "running", "failed"))).order_by(Job.created_at, Job.id))
    for job in jobs:
        try:
            require_job_read(db, actor, job)
        except HTTPException as exc:
            if exc.status_code != 403:
                raise
            continue
        states = list(db.execute(select(JobAction.apply_status, JobAction.approved, JobAction.approval_required)
                       .where(JobAction.job_id == job.id, JobAction.lifecycle_closed.is_(False))))
        if job.status == "failed" or any(s in {"failed", "refused"} for s, _, _ in states):
            state = "Execution blocked"
        elif job.payload.get("personal_removal"):
            state = "Key removal pending"
        elif any(required and not approved and s in {"pending", "withdrawn"} for s, approved, required in states):
            state = "Review required"
        else:
            continue
        payload = job.payload
        label = str(payload.get("operation") or payload.get("workflow") or job.kind).replace("_", " ")
        if payload.get("username"):
            label += " / " + str(payload["username"])
        submission = job.result.get("submission")
        items.append(Work(id=job.id, state=state, label=label, created_at=job.created_at.replace(tzinfo=UTC),
                          finding_id=str(payload["finding_id"]) if payload.get("workflow") == "finding_repair" else None,
                          mine=isinstance(submission, dict) and submission.get("principal_id") == actor.id))
    return sorted(items, key=lambda w: w.state == "Review required")


class Summary(BaseModel):
    id: str
    version: int
    rule: str
    state: str
    severity: str
    name: str
    kind: str
    resource_id: str
    property: str
    owner: str
    coverage: str
    first_seen: datetime
    last_seen: datetime
    verified_at: datetime | None
    resolved_at: datetime | None
    expires_at: datetime | None
    previous_id: str | None


class Signal(BaseModel):
    category: str
    severity: str
    title: str
    owner: str = "Root administrators"
    impact: str
    desired: str
    observed: str
    since: datetime | None = None
    deadline: datetime | None = None
    finding: str | None = None
    job: str | None = None
    person: str | None = None
    service: str | None = None
    resource_id: str | None = None
    review_since: datetime | None = None


class Operations(BaseModel):
    evaluated_at: datetime
    signals: list[Signal]
    certificates: list[Certificate]
    coverage: dict[str, int]
    oldest_observation: datetime | None
    next_stale: datetime | None


def evidence(values: tuple[str, ...] | None) -> str:
    if values is None:
        return "Unknown"
    if not values:
        return "None"
    if any(v.startswith("SHA256:") for v in values):
        return f"{len(values)} key(s) · compare fingerprints in details"
    return ", ".join(values)


def deadline_signal(name: str, expiry: datetime, at: datetime, person: str | None = None) -> Signal:
    expired = expiry <= at
    return Signal(category="Deadlines", severity="critical" if expired else "high",
                  title=name + (" expired" if expired else " expiring"),
                  owner="Root administrators" if person else "Platform administrators",
                  impact=("Scheduled transfers may stop. Ask the end user to rotate the key."
                          if person else "Service connectivity may fail. Arrange certificate renewal."),
                  desired="Valid for more than " + ("7 days" if person else "14 days"),
                  observed="Expired" if expired else "Renewal due", deadline=expiry,
                  person=person, service=None if person else name)


def operations(db: Session, rows: list[Summary], checks: list[Comparison], work: list[Work],
               inventory: CertificateInventory | None, at: datetime, staffed: set[str]) -> Operations:
    signals: list[Signal] = []
    coverage: dict[str, int] = {}
    current = {(c.kind, c.resource_id, c.property): c for c in checks}
    owners = {c.resource_id: c.owner if c.owner in staffed else "Root administrators" for c in checks}
    tracked = set()
    requests = {e.finding_id: e.at.replace(tzinfo=UTC) for e in db.execute(
        select(FindingEvent.finding_id, FindingEvent.at).where(
            FindingEvent.root_id == db.info["root_id"], FindingEvent.action == "request_exception",
            FindingEvent.finding_id.in_([r.id for r in rows if r.state == "exception_requested"])
        ).order_by(FindingEvent.version))}
    for row in rows:
        key = (row.kind, row.resource_id, row.property)
        tracked.add((*key, row.rule))
        if row.state == "excepted":
            continue
        check = current.get(key)
        gap = row.rule == "coverage"
        impact = ("Access cannot be confirmed until evidence is refreshed." if gap else
                  "Transfers may fail or access may exceed the approved scope.")
        since = requests.get(row.id)
        due = since + timedelta(hours=REVIEW_HOURS) if since else None
        if not gap and check and check.coverage != "fresh":
            impact = "Earlier drift remains open. Current access cannot be confirmed."
        elif not gap and row.property == "Group":
            impact = "Members may lose access to folders assigned through this role."
        elif not gap and row.property == "Account":
            impact = "End users may be unable to connect to this target."
        signals.append(Signal(category="Coverage" if gap else "Drift", severity=row.severity,
                              review_since=since, deadline=due, resource_id=row.resource_id,
                              title=f"{row.name} · {row.property} · {row.state.replace('_', ' ')}",
                              owner=row.owner, impact=impact, since=row.first_seen, finding=row.id,
                              desired=evidence(check.desired) if check else "Review scope",
                              observed=evidence(check.evidence.observed) if check and check.evidence
                              and check.coverage == "fresh" else "Unknown · " + row.coverage))
    for c in checks:
        coverage[c.coverage] = coverage.get(c.coverage, 0) + 1
        gap = c.coverage != "fresh"
        if (gap or c.difference) and (c.kind, c.resource_id, c.property, "coverage" if gap else "drift") not in tracked:
            signals.append(Signal(category="Coverage" if gap else "Drift", severity="high",
                                  title=f"{c.name} · {c.property}", owner=owners[c.resource_id],
                                  impact="Check the resource before relying on its access.",
                                  desired=evidence(c.desired), observed="Unknown · " + c.coverage if gap
                                  else evidence(c.evidence.observed if c.evidence else None)))
    by_finding = {i.finding: i for i in signals if i.finding}
    for w in work:
        review = w.state == "Review required"
        due = w.created_at + timedelta(hours=REVIEW_HOURS) if review else None
        linked = by_finding.get(w.finding_id) if w.finding_id else None
        if linked and not linked.job:
            linked.job = w.id
            if review:
                linked.review_since = w.created_at
                linked.deadline = due
                linked.impact += " " + ("Another reviewer must decide your submission." if w.mine
                                        else "Independent review required.")
            else:
                linked.severity = "critical"
                linked.impact = w.state + ". " + linked.impact
            continue
        signals.append(Signal(category="Decisions" if review else "Enforcement",
                              severity=("high" if due and due <= at else "medium") if review else "critical",
                              title=w.state + " · " + w.label, owner=linked.owner if linked else "Root administrators",
                              impact=("Awaiting independent review. " + ("You submitted this change." if w.mine else "")
                                      if review else "The requested change may still be unenforced."),
                              desired="Decision within 24 hours" if review else "Change applied",
                              observed="Review overdue" if due and due <= at else w.state,
                              review_since=w.created_at if review else None, since=w.created_at, deadline=due, finding=w.finding_id, job=w.id))
    root = db.info["root_id"]
    keys = select(Entitlement.principal_id, Principal.username, Entitlement.target_name, PortalCredential.expires_at
        ).select_from(PortalCredential).join(InboundAuthorizedKey, InboundAuthorizedKey.id == PortalCredential.key_id
        ).join(Entitlement, Entitlement.id == InboundAuthorizedKey.entitlement_id
        ).join(Principal, Principal.id == Entitlement.principal_id).where(
            PortalCredential.root_id == root, Entitlement.root_id == root, PortalCredential.revoked_at.is_(None),
            InboundAuthorizedKey.enabled.is_(True), Entitlement.target_id == InboundAuthorizedKey.user_id,
            Entitlement.disabled_at.is_(None), Entitlement.deleted_at.is_(None),
            Principal.deleted_at.is_(None), Principal.is_active.is_(True),
            PortalCredential.expires_at <= at.replace(tzinfo=None) + timedelta(days=KEY_DAYS))
    for person, username, target, expires in db.execute(keys):
        alert = deadline_signal(f"{username} · {target} SSH key", expires.replace(tzinfo=UTC), at, person)
        alert.owner = owners.get(person, alert.owner)
        signals.append(alert)
    certificates = inventory.observe() if inventory else [
        Certificate(service=name, attempted_at=at, expires_at=None) for name in SERVICES]
    for cert in certificates:
        if cert.expires_at is None:
            signals.append(Signal(category="Coverage", severity="medium", title=cert.service + " unavailable",
                                  owner="Platform administrators", impact="Certificate expiry cannot be confirmed.",
                                  desired="Expiry observed", observed="Unknown", service=cert.service))
        elif cert.expires_at <= at + timedelta(days=CERTIFICATE_DAYS):
            signals.append(deadline_signal(cert.service, cert.expires_at, at))
    from sftp_access_manager.database.models import AdministratorRoot, PasswordCredential
    from sftp_access_manager.identity.protection import restrictions
    accounts = db.scalars(select(PasswordCredential).join(AdministratorRoot,
        AdministratorRoot.principal_id == PasswordCredential.principal_id).where(
            AdministratorRoot.root_id == db.info["root_id"]))
    restricted = sum("account" in restrictions(c, at.replace(tzinfo=None)) for c in accounts)
    if restricted:
        signals.append(Signal(category="Enforcement", severity="high", owner="Superuser",
            title="Administrator sign-in restricted", desired="Normal sign-in",
            observed=f"{restricted} affected in this root",
            impact="Contact the superuser to review sign-in restrictions. Existing sessions remain valid."))
    order = ("Drift", "Enforcement", "Deadlines", "Coverage", "Decisions")
    signals.sort(key=lambda i: (RANK[i.severity], order.index(i.category), i.deadline or i.since or at,
                                i.title, i.finding or i.job or i.person or ""))
    return Operations(evaluated_at=at, signals=signals, certificates=certificates, coverage=coverage,
                      oldest_observation=min((c.evidence.observed_at for c in checks
                                              if c.evidence and c.evidence.observed_at), default=None),
                      next_stale=min((c.valid_until for c in checks if c.valid_until and c.coverage == "fresh"),
                                     default=None))
