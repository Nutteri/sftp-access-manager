"""One bounded decision over the exact submitted onboarding actions."""
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.database.models import AuditEvent, Entitlement, Job, JobAction, PermissionGrant
from sftp_access_manager.database.repositories import JobActionRepository
from tests.unit.test_access_requests import ALICE
from tests.unit.test_admin_management_api import TEMP, activate, browser, factory
from tests.unit.test_people import ADMINS, setup_admin
from tests.unit.test_provisioning import inventory, review


@pytest.fixture()
def pending(factory: sessionmaker[Session], inventory: None) -> tuple[TestClient, str, dict[str, Any], list[str]]:
    owner, client, _, roots = setup_admin(factory)
    path, body = review(client, ALICE)
    response = client.post(path + "/submit", json=body)
    assert response.status_code == 202, response.text
    url = "/jobs/" + response.json()["provisioning_job_id"] + "/request-approval"
    review_response = client.get(url)
    assert review_response.status_code == 200, review_response.text
    data = review_response.json()
    assert data["requester"] == "admin" and data["review"]["person"] == "alice"
    assert len(data["actions"]) == 6 and TEMP not in review_response.text
    assert owner.post(ADMINS, json=dict(username="independent", password=TEMP, root_ids=roots)).is_success
    client = browser(factory)
    activate(client, "independent")
    client.headers["X-SFTP-Root"] = roots[0]
    return client, url, {"decision":"approve", "reason":"Checked invoices access",
                         "action_count":6, "digest":data["digest"]}, roots


Pending = tuple[TestClient, str, dict[str, Any], list[str]]


def test_atomic_approval(factory: sessionmaker[Session], pending: Pending) -> None:
    client, url, body, roots = pending
    client.headers["X-SFTP-Root"] = roots[1]
    assert client.get(url).status_code == 404
    assert client.post(url, json=body).status_code == 404
    client.headers["X-SFTP-Root"] = roots[0]
    assert client.post(url, json=dict(body, reason="  ")).status_code == 422
    assert client.post(url, json=dict(body, digest="f"*64)).status_code == 409
    assert client.post(url, json=dict(body, action_count=5)).status_code == 409
    assert client.post(url, json=dict(body, action_ids=[])).status_code == 422
    assert client.post(url, json=body).status_code == 200
    assert client.post(url, json=body).status_code == 409
    with factory() as db:
        records = list(db.scalars(select(JobAction)))
        assert all(r.approved_by == "independent" and r.approved and r.approval_reason == body["reason"]
                   and r.apply_status == "approved" and r.execution_attempts == 0 for r in records)
        assert not db.scalars(select(Entitlement)).one().effective
        audit = db.scalars(select(AuditEvent).where(AuditEvent.action=="access_request_approved")).one()
        assert audit.details["digest"] == body["digest"]
        assert {a["id"] for a in audit.details["actions"]} == {r.id for r in records}
        assert db.scalars(select(Job)).one().status == "pending"


def test_rejection_closes_remaining_actions(factory: sessionmaker[Session], pending: Pending) -> None:
    client, url, body, _ = pending
    assert client.post(url, json=dict(body, decision="reject")).status_code == 200
    assert client.post(url, json=body).status_code == 409
    with factory() as db:
        assert db.scalars(select(Job)).one().status == "rejected"
        assert all(a.lifecycle_closed and not a.approved for a in db.scalars(select(JobAction)))
        assert db.scalar(select(AuditEvent).where(AuditEvent.action=="access_request_rejected"))


@pytest.mark.parametrize("change", ["modified", "missing", "partial", "attempted", "dependency", "unrelated"])
def test_changed_plan_refused(factory: sessionmaker[Session], pending: Pending, change: str) -> None:
    client, url, body, _ = pending
    with factory.begin() as db:
        action = db.scalars(select(JobAction).order_by(JobAction.action_index.desc())).first()
        assert action
        if change == "modified":
            action.action = {**action.action, "description":"Different plan"}
        elif change == "missing":
            db.delete(action)
        elif change == "partial":
            action.approved = True
        elif change == "attempted":
            action.execution_attempts = 1
        elif change == "dependency":
            db.scalars(select(PermissionGrant)).one().enabled = False
        else:
            job = db.scalars(select(Job)).one()
            job.payload = {**job.payload, "workflow":"user_reconcile"}
    assert client.post(url, json=body).status_code == 409
    with factory() as db:
        assert not db.scalar(select(JobAction).where(JobAction.approved_by.is_not(None)))


def test_late_failure_rolls_back_earlier_approvals(factory: sessionmaker[Session], pending: Pending,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    client, url, body, _ = pending
    original = JobActionRepository.record_approval

    def fail_last(repo: JobActionRepository, action: JobAction, **kwargs: Any) -> JobAction:
        if action.action_index == 5:
            raise ValueError("Final action unavailable")
        return original(repo, action, **kwargs)

    monkeypatch.setattr(JobActionRepository, "record_approval", fail_last)
    assert client.post(url, json=body).status_code == 409
    with factory() as db:
        assert not db.scalar(select(JobAction).where(JobAction.approved))
        assert not db.scalar(select(AuditEvent).where(AuditEvent.action=="access_request_approved"))


def test_second_admin_can_review_without_draft_access(factory: sessionmaker[Session], pending: Pending) -> None:
    _, url, body, roots = pending
    from tests.unit.test_admin_management_api import login, PASSWORD
    owner = browser(factory)
    login(owner,"bootstrap",PASSWORD)
    assert owner.post(ADMINS,json={"username":"reviewer","password":TEMP,"root_ids":[roots[0]]}).is_success
    other = browser(factory)
    activate(other,"reviewer")
    other.headers["X-SFTP-Root"] = roots[0]
    assert other.get("/access-requests").json() == []
    assert other.get(url).is_success
    assert other.post(url,json=body).json()["actor"] == "reviewer"


def test_workflow_queue(pending: Pending) -> None:
    client, url, body, roots = pending
    endpoint = "/jobs?workflow=true"
    job_id = url.split("/")[2]
    row = next(j for j in client.get(endpoint).json() if j["id"] == job_id)
    assert row["whole_request"] and not row["mine"] and len(row["actions"]) == 6
    assert "payload" not in row and "result" not in row and "parameters" not in row["actions"][0]
    assert client.post(url, json=body).is_success
    trace = client.get("/audit-events", params={"view": "All events", "trace": job_id, "limit": 100}).json()
    assert all(trace["counts"][view] for view in ("Access", "Configuration", "Administrative"))
    assert any(item["action"] == "policy.role.created" for item in trace["items"])
    reviewed = next(j for j in client.get(endpoint).json() if j["id"] == job_id)
    assert not reviewed["whole_request"] and all(a["approved"] for a in reviewed["actions"])
    client.headers["X-SFTP-Root"] = roots[1]
    assert job_id not in client.get(endpoint).text
