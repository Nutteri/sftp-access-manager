"""Evidence lifecycle. Never turn absent evidence into an empty observation."""
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
import json
from typing import Literal

from pydantic import AwareDatetime, BaseModel

FRESH_FOR = timedelta(minutes=15)
Values = tuple[str, ...]
Coverage = Literal["fresh", "missing", "failed", "partial", "stale", "policy_changed", "unsupported"]


@dataclass(frozen=True)
class Check:
    kind: str
    resource_id: str
    name: str
    owner: str
    property: str
    collector: str
    desired: Values
    version: str

    @property
    def key(self) -> str:
        return json.dumps([self.kind, self.resource_id, self.property])

    @property
    def revision(self) -> str:
        return sha256(json.dumps([self.key, self.name, self.collector, self.desired, self.version]).encode()).hexdigest()


class Evidence(BaseModel):
    collector: str
    attempted_revision: str
    fresh_seconds: int
    attempted_at: AwareDatetime
    outcome: Literal["success", "failed", "partial", "unsupported"]
    observed_at: AwareDatetime | None = None
    observed: Values | None = None
    revision: str | None = None
    previous_desired: Values | None = None


class Comparison(BaseModel):
    kind: str
    resource_id: str
    name: str
    owner: str
    property: str
    collector: str
    desired: Values
    policy_revision: str
    coverage: Coverage
    evidence: Evidence | None
    valid_until: AwareDatetime | None
    difference: bool


class HealthReport(BaseModel):
    root: str
    evaluated_at: AwareDatetime
    fresh_seconds: int
    status: Literal["different", "incomplete", "compliant", "empty"]
    differences: int
    active_findings: int = 0
    incomplete: int
    resources: int
    checks: list[Comparison]


def record(check: Check, previous: Evidence | None, observed: Values | None,
           at: datetime, *, partial: bool = False) -> Evidence:
    if observed is not None and not partial and check.collector != "unsupported":
        return Evidence(collector=check.collector, attempted_revision=check.revision,
                        fresh_seconds=int(FRESH_FOR.total_seconds()),
                        attempted_at=at, outcome="success", observed_at=at, observed=observed,
                        revision=check.revision, previous_desired=check.desired)
    return Evidence(collector=check.collector, attempted_revision=check.revision,
                    fresh_seconds=previous.fresh_seconds if previous else int(FRESH_FOR.total_seconds()),
                    attempted_at=at, outcome="unsupported" if check.collector == "unsupported" else
                    "partial" if partial else "failed",
                    observed_at=previous.observed_at if previous else None,
                    observed=previous.observed if previous else None,
                    revision=previous.revision if previous else None,
                    previous_desired=previous.previous_desired if previous else None)


def compare(check: Check, evidence: Evidence | None, now: datetime) -> Comparison:
    expiry = (evidence.observed_at + min(FRESH_FOR, timedelta(seconds=evidence.fresh_seconds))
              if evidence and evidence.observed_at else None)
    coverage: Coverage
    if check.collector == "unsupported":
        coverage = "unsupported"
    elif not evidence:
        coverage = "missing"
    elif evidence.outcome != "success":
        coverage = evidence.outcome
    elif evidence.revision != check.revision:
        coverage = "policy_changed"
    elif not expiry or evidence.observed is None or not evidence.observed_at or evidence.previous_desired != check.desired:
        coverage = "missing"
    elif not evidence.observed_at <= now < expiry:
        coverage = "stale"
    else:
        coverage = "fresh"
    difference = bool(evidence and evidence.observed is not None and
                      evidence.observed != evidence.previous_desired)
    return Comparison(kind=check.kind, resource_id=check.resource_id, name=check.name, owner=check.owner,
                      property=check.property, collector=check.collector, desired=check.desired,
                      policy_revision=check.revision, evidence=evidence, valid_until=expiry,
                      coverage=coverage, difference=difference)


def summarize(root: str, checks: list[Comparison], now: datetime) -> HealthReport:
    incomplete = sum(row.coverage != "fresh" for row in checks)
    differences = sum(row.difference for row in checks)
    checks.sort(key=lambda row: (not row.difference, row.coverage == "fresh", row.kind, row.name, row.property))
    return HealthReport(root=root, evaluated_at=now, fresh_seconds=int(FRESH_FOR.total_seconds()),
                        status="different" if differences else "incomplete" if incomplete else
                        "compliant" if checks else "empty", differences=differences, incomplete=incomplete,
                        resources=len({(c.kind, c.resource_id) for c in checks}), checks=checks)
