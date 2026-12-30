"""Join evidence only through exact identifiers in the authorized root."""
from collections import defaultdict
from collections.abc import Iterator, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import AuditEvent, Finding, Job, JobAction


Index = tuple[dict[str, object], dict[str, dict[str, object]], dict[str, str], dict[str, list[str]]]


def index(db: Session) -> Index:
    root = db.info["root_id"]
    findings: dict[str, object] = {f.id: f.comparison.get("resource_id") for f in db.scalars(select(Finding).where(Finding.root_id == root))}
    jobs = {j.id: j.payload for j in db.scalars(select(Job).where(Job.root_id == root))}
    actions: dict[str, str] = {}
    hashes: dict[str, list[str]] = defaultdict(list)
    for identifier, job_id, fingerprint in db.execute(select(JobAction.id, JobAction.job_id,
            JobAction.planned_action_hash).join(Job).where(Job.root_id == root)):
        actions[identifier] = job_id
        hashes[fingerprint].append(identifier)
    return findings, jobs, actions, hashes


def references(db: Session, events: Sequence[AuditEvent], lookup: Index | None = None) -> dict[str, dict[str, str]]:
    if not events:
        return {}
    findings, jobs, actions, hashes = lookup or index(db)
    links: dict[str, dict[str, str]] = {}
    for event in events:
        data = {**event.metadata_json, **event.details}
        target = event.target_id or ""
        action = target if event.target_type == "job_action" else str(data.get("action_id", ""))
        if event.target_type == "planned_action" and len(hashes.get(target, [])) == 1:
            action = hashes[target][0]
        job = target if event.target_type == "job" else actions.get(action, str(data.get("job_id", "")))
        payload = jobs.get(job, {})
        finding = target if event.target_type == "finding" else str(payload.get("finding_id", ""))
        refs: dict[str, str] = {}
        if action in actions:
            refs["action_id"] = action
        if job in jobs:
            refs["job_id"] = job
        if finding in findings:
            refs["finding_id"] = finding
            refs["resource_id"] = str(findings[finding])
        for key in ("access_request_id", "user_id", "role_id", "folder_id", "grant_id", "entitlement_id", "person_id"):
            if isinstance(payload.get(key), str):
                refs[key] = str(payload[key])
        links[event.id] = refs
    return links


IDENTIFIERS = frozenset({
    "job_id", "action_id", "user_id", "target_id", "role_id", "folder_id", "grant_id", "finding_id",
    "entitlement_id", "access_request_id", "correlation_id", "request_id", "resource_id", "person_id",
    "principal_id", "key_id", "removal_job_id", "provisioning_job_id", "team_id", "actor_id",
    "jobId", "actionId", "userId", "correlationId", "requestId", "related_user_id",
})


def identifiers(data: object) -> Iterator[str]:
    if isinstance(data, dict):
        for key, value in data.items():
            if key in IDENTIFIERS and isinstance(value, str):
                yield value
            elif isinstance(value, (dict, list)):
                yield from identifiers(value)
    elif isinstance(data, list):
        for item in data:
            yield from identifiers(item)


def trace_ids(db: Session, trace: str) -> set[str]:
    """Expand workflow edges only. Sharing an actor or a folder does not join unrelated jobs."""
    root = db.info["root_id"]
    jobs: dict[str, set[str]] = {}
    for job_id, payload in db.execute(select(Job.id, Job.payload).where(Job.root_id == root)):
        jobs[job_id] = {value for key in ("access_request_id", "finding_id")
                        if isinstance(value := payload.get(key), str)}
    for action_id, job_id in db.execute(select(JobAction.id, JobAction.job_id).join(Job).where(Job.root_id == root)):
        jobs[job_id].add(action_id)
    related = {trace}
    for job_id, edges in jobs.items():
        if trace == job_id or trace in edges:
            related.update(edges)
            related.add(job_id)
    matches: set[str] = set()
    rows = db.scalars(select(AuditEvent).where(AuditEvent.root_id == root).execution_options(yield_per=500))
    lookup = index(db)
    for batch in rows.partitions():
        links = references(db, batch, lookup)
        for event in batch:
            values = {event.id, event.target_id, *links[event.id].values(),
                      *identifiers(event.metadata_json), *identifiers(event.details)}
            if related.intersection(values):
                matches.add(event.id)
    return matches
