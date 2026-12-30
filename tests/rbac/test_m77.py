"""Review the same submitted plan through every management entry point."""
from unittest.mock import Mock

import pytest
from sqlalchemy import select

from sftp_access_manager.core.review_authority import ReviewDenied, verify
from sftp_access_manager.database.models import Job, JobAction
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.worker.apply import WorkerApplyService
from tests.rbac.test_m71 import Factory
from tests.unit.test_access_requests import ALICE
from tests.unit.test_admin_management_api import TEMP, activate, browser, factory
from tests.unit.test_people import ADMINS, setup_admin
from tests.unit.test_provisioning import inventory, review


def exercise(factory: Factory, worker: Factory, change: str) -> None:
    owner, client, requester, roots = setup_admin(factory)
    path, body = review(client, ALICE)
    posted = client.post(path + "/submit", json=body)
    assert posted.status_code == 202, posted.text
    identifier = posted.json()["provisioning_job_id"]
    job_url = "/jobs/" + identifier
    url = job_url + "/request-approval"
    data = client.get(url).json()
    decision = dict(decision="approve", reason="Checked all dependencies", action_count=len(data["actions"]),
                    digest=data["digest"])
    action_id = data["actions"][0]["id"]
    single = job_url + "/actions/" + action_id
    reason = {"reason": "Independent review"}
    for endpoint, payload in [(url, decision), (single+"/approve", reason), (single+"/reapprove", reason)]:
        response = client.post(endpoint, json=payload)
        assert response.status_code == 409 and "different administrator" in response.text, response.text
    created = owner.post(ADMINS, json=dict(username="other", password=TEMP, root_ids=roots)).json()
    reviewer = browser(factory)
    activate(reviewer, "other")
    reviewer.headers["X-SFTP-Root"] = roots[0]
    approved = reviewer.post(url, json=decision)
    assert approved.status_code == 200, approved.text
    with worker() as db:
        bind_worker(db, "/sftp/a")
        job = db.get(Job, identifier)
        assert job and job.result["submission"]["principal_id"] == requester
        for record in db.scalars(select(JobAction).where(JobAction.job_id == identifier)):
            verify(db, job, record)
    if change == "demoted":
        assert owner.put(ADMINS+"/"+created["id"]+"/roots", json=dict(version=created["version"],
            root_ids=[roots[0]], assignments=[dict(root_id=roots[0], role="read_only_auditor")])).is_success
    elif change == "restore":
        for operation in ["disable", "restore"]:
            assert owner.post(ADMINS+"/"+requester+"/lifecycle/"+operation, json={"confirm":"admin"}).is_success
    elif change == "team":
        assert client.put("/ownership/teams", json=dict(name="Ops", members=[created["id"]])).is_success
    elif change == "evidence":
        with factory.begin() as db:
            job = db.get(Job, identifier)
            assert job
            job.result = {**job.result, "reviews": {action_id: job.result["reviews"][action_id]}}
    else:
        with factory.begin() as db:
            job = db.get(Job, identifier)
            assert job
            job.payload = {**job.payload, "changed": True}
    with worker() as db:
        bind_worker(db, "/sftp/a")
        job, action = db.get(Job, identifier), db.get(JobAction, action_id)
        assert job and action
        with pytest.raises(ReviewDenied):
            verify(db, job, action)
        executor = Mock(enable_real_execution=True)
        service = WorkerApplyService(db, executor=executor, managed_roots=("/sftp/a",), real_execution_enabled=True)
        result = service.apply_job_action(action_id)
        assert not result.applied_count and action.apply_status == "refused" and not action.execution_attempts
        assert action.apply_error and "authority" in action.apply_error
        executor.run.assert_not_called()
    if change == "demoted":
        assert client.post(single + "/reapprove", json=reason).status_code == 409
        assert owner.post(ADMINS, json=dict(username="replacement", password=TEMP, root_ids=[roots[0]])).is_success
        replacement = browser(factory)
        activate(replacement, "replacement")
        retry = replacement.post(single + "/reapprove", json=reason)
        assert retry.is_success, retry.text
        with worker() as db:
            bind_worker(db, "/sftp/a")
            job, action = db.get(Job, identifier), db.get(JobAction, action_id)
            assert job and action and action.approved_by == "replacement"
            verify(db, job, action)
            later = db.scalars(select(JobAction).where(JobAction.job_id == identifier, JobAction.id != action_id)).first()
            assert later
            with pytest.raises(ReviewDenied):
                verify(db, job, later)


@pytest.mark.parametrize("change", ["demoted", "team", "restore", "plan", "evidence"])
def test_independent_review(factory: Factory, inventory: None, change: str) -> None:
    exercise(factory, factory, change)


def test_transfer_does_not_survive_requester_restoration(factory: Factory) -> None:
    from tests.rbac.test_m72 import TRANSFERS, create_team
    from tests.unit.test_people import PEOPLE

    owner, client, requester, roots = setup_admin(factory)
    person = client.post(PEOPLE, json=dict(username="employee", password=TEMP)).json()["id"]
    team = create_team(client, requester)
    data = dict(kind="end user", resource_id=person, revision=0, destination=team,
                action="request", reason="Delegate support")
    assert client.post(TRANSFERS, json=data).json() == {"revision": 1}
    assert owner.post(ADMINS, json=dict(username="reviewer", password=TEMP, root_ids=[roots[0]])).is_success
    other = browser(factory)
    activate(other, "reviewer")
    for operation in ("disable", "restore"):
        assert owner.post(ADMINS+"/"+requester+"/lifecycle/"+operation, json={"confirm":"admin"}).is_success
    data.update(revision=1, action="approve")
    response = other.post(TRANSFERS, json=data)
    assert response.status_code == 409 and "authority changed" in response.text
    data["action"] = "reject"
    assert other.post(TRANSFERS, json=data).is_success


def test_stale_submitter_cannot_receive_approval(factory: Factory, inventory: None) -> None:
    owner, client, requester, roots = setup_admin(factory)
    path, body = review(client, ALICE)
    posted = client.post(path + "/submit", json=body)
    job = "/jobs/" + posted.json()["provisioning_job_id"]
    assert owner.post(ADMINS, json=dict(username="reviewer", password=TEMP, root_ids=[roots[0]])).is_success
    other = browser(factory)
    activate(other, "reviewer")
    data = other.get(job + "/request-approval").json()
    decision = dict(decision="approve", reason="Checked all dependencies", action_count=len(data["actions"]),
                    digest=data["digest"])
    assert owner.put(ADMINS+"/"+requester+"/roots", json={"root_ids":[roots[1]]}).is_success
    batch = other.post(job+"/request-approval", json=decision)
    assert batch.status_code == 409 and "authority changed" in batch.text
    first = job + "/actions/" + data["actions"][0]["id"]
    assert other.post(first+"/approve", json={"reason":"Review"}).status_code == 409
    with factory() as db:
        assert not db.scalar(select(JobAction).where(JobAction.approved.is_(True)))
