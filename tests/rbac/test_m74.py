"""Persistent incident and exception lifecycle through authenticated routes."""
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select

from sftp_access_manager.database.models import Finding
from sftp_access_manager.linux.executor import CommandResult
from tests.rbac.test_m71 import Factory, READ_ONLY_AUDITOR, assign
from tests.unit.test_admin_management_api import TEMP, activate, browser, factory
from tests.unit.test_people import ADMINS, setup_admin

URL = "/findings"


class Inventory:
    state = "absent"

    def run(self, args: Sequence[str]) -> CommandResult:
        assert args[0] == "getent"
        if args[1] == "passwd":
            output = "root:x:0:0::/root:/bin/bash"
        elif self.state == "failed":
            return CommandResult(tuple(args), 1, "", "private failure detail", False)
        else:
            output = "root:x:0:\n" + ("sftp_test:x:1234:\n" if self.state == "present" else "")
        return CommandResult(tuple(args), 0, output, "", False)


def refresh(client: TestClient) -> None:
    result = client.post("/resource-health/refresh")
    assert result.status_code == 200, result.text


def test_occurrence(factory: Factory) -> None:
    _, client, _, roots = setup_admin(factory)
    source = Inventory()
    client.app.state.inventory_executor = source
    assert client.post("/roles", json=dict(name="operators", linux_group="sftp_test")).is_success
    refresh(client)
    queue = client.get(URL).json()
    assert client.get("/resource-health").json()["active_findings"] == 2
    assert queue["active"] == 2 and queue["affected"] == 1
    item = queue["items"][0]
    assert item["rule"] == "drift"
    path = URL + "/" + item["id"]
    payload = dict(version=item["version"], action="investigate", reason="Reviewing the group")
    assert client.post(path, json=payload).is_success
    assert client.post(path, json=payload).status_code == 409
    refresh(client)
    assert client.get(URL+"?limit=1").json()["total"] == 2
    source.state = "failed"
    refresh(client)
    result = client.get(path)
    assert "private failure detail" not in result.text
    assert result.json()["item"]["state"] == "investigating"
    assert result.json()["item"]["coverage"] == "failed"
    source.state = "present"
    refresh(client)
    assert client.get("/resource-health").json()["active_findings"] == 0
    assert client.get(URL).json()["active"] == 0
    detail = client.get(path).json()
    assert detail["item"]["resolved_at"] and len(detail["history"]) == 5
    source.state = "absent"
    refresh(client)
    assert client.get(URL).json()["items"][0]["previous_id"] == item["id"]
    assert client.get(URL+"?view=resolved").json()["total"] == 3
    client.headers["X-SFTP-Root"] = roots[1]
    assert client.get("/resource-health").json()["active_findings"] == 0
    assert client.get(URL).json()["active"] == 0
    assert client.get(path).status_code == client.post(path, json=payload).status_code == 404
    client.headers["X-SFTP-Root"] = roots[0]
    assign(factory, READ_ONLY_AUDITOR)
    assert client.get(path).is_success and client.post(path, json=payload).status_code == 403
    assert client.get("/resource-health").is_success
    assert client.post("/resource-health/refresh").status_code == 403
    assert client.post(path+"/verify", json={"version": 1}).status_code == 403


def test_exception(factory: Factory) -> None:
    owner, client, _, roots = setup_admin(factory)
    client.app.state.inventory_executor = Inventory()
    assert client.post("/roles", json=dict(name="operators", linux_group="sftp_test")).is_success
    refresh(client)
    item = client.get(URL).json()["items"][0]
    path = URL + "/" + item["id"]
    request = dict(action="request_exception", version=item["version"], reason="Migration downtime")
    assert client.post(path, json=request).status_code == 409
    request.update(expires_at=(datetime.now(UTC)+timedelta(days=1)).isoformat())
    version = client.post(path, json=request).json()["version"]
    decision = dict(action="approve", version=version, reason="Checked migration window")
    assert client.post(path, json=decision).status_code == 403
    assert owner.post(ADMINS, json=dict(username="reviewer", password=TEMP, root_ids=roots)).is_success
    reviewer = browser(factory)
    activate(reviewer, "reviewer")
    reviewer.headers["X-SFTP-Root"] = roots[0]
    assert reviewer.post(path, json=decision).is_success
    refresh(client)
    assert client.get(URL+"?view=exceptions").json()["total"] == 1
    assert client.get("/resource-health").json()["status"] == "different"
    with factory.begin() as db:
        finding = db.scalars(select(Finding).where(Finding.id == item["id"])).one()
        finding.expires_at = datetime(2020,1,1)
    assert client.get(path).json()["item"]["state"] == "open"
    refresh(client)
    assert client.get(path).json()["history"][0]["action"] == "expired"


def test_changed_policy_requires_review(factory: Factory) -> None:
    from sftp_access_manager.database.models import Role
    _, client, _, _ = setup_admin(factory)
    client.app.state.inventory_executor = Inventory()
    assert client.post("/roles", json=dict(name="operators", linux_group="sftp_test")).is_success
    refresh(client)
    item = client.get(URL).json()["items"][0]
    path = URL + "/" + item["id"]
    request = dict(action="request_exception", version=item["version"], reason="Migration downtime",
                   expires_at=(datetime.now(UTC)+timedelta(days=1)).isoformat())
    assert client.post(path, json=request).is_success
    with factory.begin() as db:
        role = db.scalars(select(Role)).one()
        role.description = "Revised policy"
    assert client.get(path).json()["item"]["state"] == "open"
    refresh(client)
    assert client.get(path).json()["history"][0]["action"] == "invalidated"
    with factory.begin() as db:
        db.scalars(select(Role)).one().retired = True
    result = client.post("/resource-health/refresh").json()
    assert result["status"] == "incomplete" and result["active_findings"] == 2
    assert client.get(path).json()["item"]["coverage"] == "out of scope"
