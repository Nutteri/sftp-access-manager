"""Review an isolated repair and verify against a new observation."""
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select

from sftp_access_manager.core.remediation import check_repair
from sftp_access_manager.database.models import Job, JobAction, Role
from sftp_access_manager.identity.boundary import bind_worker
from tests.rbac.test_m71 import Factory
from tests.rbac.test_m74 import Inventory, refresh
from tests.unit.test_admin_management_api import TEMP, activate, browser, factory
from tests.unit.test_people import ADMINS, setup_admin


def prepare(factory: Factory) -> tuple[TestClient, TestClient, str, Inventory]:
    owner, client, _, roots = setup_admin(factory)
    source = Inventory()
    client.app.state.inventory_executor = source
    assert client.post("/roles", json=dict(name="operators", linux_group="sftp_test")).is_success
    assert client.post("/roles", json=dict(name="unrelated", linux_group="sftp_other")).is_success
    refresh(client)
    item = client.get("/findings?search=operators").json()["items"][0]
    path = "/findings/" + item["id"]
    assert owner.post(ADMINS, json=dict(username="reviewer", password=TEMP, root_ids=roots)).is_success
    reviewer = browser(factory)
    activate(reviewer, "reviewer")
    reviewer.app.state.inventory_executor = source
    reviewer.headers["X-SFTP-Root"] = roots[1]
    assert reviewer.post(path+"/preview",json={"version":1}).status_code == 404
    reviewer.headers["X-SFTP-Root"] = roots[0]
    return client, reviewer, path, source


def request_job(client: TestClient, path: str) -> str:
    version = client.get(path).json()["item"]["version"]
    preview = client.post(path+"/preview", json=dict(version=version))
    assert preview.is_success, preview.text
    plan = preview.json()
    assert len(plan["steps"]) == 1 and "sftp_test" in plan["steps"][0]
    data = dict(version=version, digest=plan["digest"], reason="Restore access group")
    assert client.post(path+"/reconcile",json={**data,"digest":"0"*64}).status_code == 409
    response = client.post(path+"/reconcile",json=data)
    assert response.is_success, response.text
    assert client.post(path+"/reconcile",json=data).json() == response.json()
    return response.json()["job_id"]


def test_repair(factory: Factory) -> None:
    client, reviewer, path, source = prepare(factory)
    job_id = request_job(client, path)
    result = reviewer.get(path).json()
    decision = dict(job_id=job_id, version=result["item"]["version"], digest=result["repair"]["digest"],
                    decision="approve", reason="Reviewed the exact group")
    assert client.post(path+"/review",json=decision).status_code == 403
    with factory() as db:
        action = db.scalars(select(JobAction)).one()
        url = f"/jobs/{job_id}/actions/{action.id}/approve"
        assert not action.approved
    assert client.post(url,json={"reason":"bypass"}).status_code == 409
    response = reviewer.post(path+"/review",json=decision)
    assert response.is_success, response.text
    assert reviewer.post(path+"/review",json=decision).status_code == 409
    with factory.begin() as db:
        bind_worker(db,"/sftp/a")
        job = db.scalars(select(Job)).one()
        action = db.scalars(select(JobAction)).one()
        assert action.approved and action.approved_by == "reviewer"
        check_repair(db,job,action)
        action.apply_status = "applied"
        job.status = "succeeded"
    item = client.get(path).json()["item"]
    assert item["state"] == "awaiting_verification"
    source.state = "failed"
    refresh(client)
    item = client.get(path).json()["item"]
    assert item["state"] == "awaiting_verification"
    source.state = "present"
    response = client.post(path+"/verify",json=dict(version=item["version"]))
    assert response.json() == {"state":"resolved"}
    assert client.get(path).json()["history"][0]["details"]["outcome"] == "verified"


def test_reject_stale(factory: Factory) -> None:
    client, reviewer, path, source = prepare(factory)
    job_id = request_job(client,path)
    detail = reviewer.get(path).json()
    decision = dict(job_id=job_id, version=detail["item"]["version"], digest=detail["repair"]["digest"],
                    decision="approve", reason="Already changed")
    source.state = "present"
    assert reviewer.post(path+"/review",json=decision).status_code == 409
    decision["decision"] = "reject"
    assert reviewer.post(path+"/review",json=decision).is_success
    assert client.get(path).json()["item"]["state"] == "open"
    source.state = "absent"
    assert request_job(client,path) != job_id


@pytest.mark.parametrize("outcome",["failed","succeeded"])
def test_failed_or_still_different(factory: Factory, outcome: str) -> None:
    client, reviewer, path, source = prepare(factory)
    job_id = request_job(client,path)
    detail = reviewer.get(path).json()
    decision = dict(job_id=job_id, version=detail["item"]["version"], digest=detail["repair"]["digest"],
                    decision="approve", reason="Reviewed")
    assert reviewer.post(path+"/review",json=decision).is_success
    with factory.begin() as db:
        bind_worker(db,"/sftp/a")
        job = db.scalars(select(Job)).one()
        action = db.scalars(select(JobAction)).one()
        from sftp_access_manager.database.models import Principal
        actor = db.get(Principal,job.payload["requester_id"])
        assert actor
        actor.is_active = False
        with pytest.raises(ValueError):
            check_repair(db,job,action)
        actor.is_active = True
        role = db.scalars(select(Role).where(Role.name=="operators")).one()
        role.description = "Changed policy"
        db.flush()
        with pytest.raises(ValueError):
            check_repair(db,job,action)
        job.status = outcome
        action.apply_status = "applied" if outcome=="succeeded" else "failed"
        action.execution_attempts = 1
    refresh(client)
    detail = client.get(path).json()
    assert detail["item"]["resolved_at"] is None
    if outcome=="failed":
        assert detail["item"]["state"]=="review_again"
        decision.update(decision="retire",version=detail["item"]["version"])
        assert reviewer.post(path+"/review",json=decision).is_success
    else:
        assert detail["history"][0]["details"]["outcome"]=="still_different"
    assert client.get(path).json()["item"]["state"]=="open"
    assert request_job(client,path)!=job_id
