"""Exercise ownership boundaries through real management sessions."""
from fastapi.testclient import TestClient
from sqlalchemy import select

from sftp_access_manager.database.models import AuditEvent
from sftp_access_manager.database.models.ownership import Member
from tests.unit.test_access_requests import ALICE, BASE, draft
from tests.unit.test_provisioning import inventory
from tests.rbac.test_m71 import ACCESS_MANAGER, Factory, assign
from tests.unit.test_admin_management_api import TEMP, activate, browser, factory
from tests.unit.test_people import ADMINS, PEOPLE, setup_admin

TEAMS = "/ownership/teams"
TRANSFERS = "/ownership/transfers"


def create_team(client: TestClient, identifier: str, name: str = "Operations") -> str:
    response = client.put(TEAMS, json=dict(name=name, members=[identifier]))
    assert response.status_code == 200, response.text
    return response.json()["id"]


def test_transfer(factory: Factory) -> None:
    owner, client, identifier, roots = setup_admin(factory)
    person = client.post(PEOPLE, json=dict(username="employee", password=TEMP)).json()["id"]
    team = create_team(client, identifier)
    assert client.get("/ownership").json()["items"][0]["team"] is None
    data = dict(kind="end user", resource_id=person, revision=0, destination=team,
                action="request", reason="Support handover")
    assert client.post(TRANSFERS, json=data).json() == {"revision": 1}
    data.update(revision=1, action="approve")
    assert client.post(TRANSFERS, json=data).status_code == 403
    assert owner.post(ADMINS, json=dict(username="reviewer", password=TEMP, root_ids=roots)).is_success
    other = browser(factory)
    activate(other, "reviewer")
    other.headers["X-SFTP-Root"] = roots[1]
    assert other.get("/ownership").json()["items"] == []
    assert other.post(TRANSFERS, json=data).status_code == 404
    other.headers["X-SFTP-Root"] = roots[0]
    assert other.post(TRANSFERS, json=data).json() == {"revision": 2}
    assert other.post(TRANSFERS, json=data).status_code == 409
    assert other.get("/ownership").json()["items"][0]["team"] == team
    with factory() as db:
        event = db.scalars(select(AuditEvent).where(AuditEvent.action == "ownership.approve")).one()
        assert event.details["actor_id"] != event.details["requester"] == identifier
        assert event.details["destination"] == team and event.root_id == roots[0]


def test_member(factory: Factory) -> None:
    _, client, identifier, roots = setup_admin(factory)
    team = create_team(client, identifier)
    client.headers["X-SFTP-Root"] = roots[1]
    assert client.post(PEOPLE, headers={"X-SFTP-Team": team},
                       json=dict(username="bad", password=TEMP)).status_code == 403
    client.headers["X-SFTP-Root"] = roots[0]
    other = client.post(PEOPLE, json=dict(username="outside", password=TEMP)).json()["id"]
    assign(factory, ACCESS_MANAGER)
    assert client.put(TEAMS, json=dict(name="Extra", members=[identifier])).status_code == 403
    assert client.patch(PEOPLE + "/" + other, json=dict(display_name="Denied")).status_code == 403
    response = client.post(PEOPLE, json=dict(username="inside", password=TEMP))
    assert response.status_code == 201, response.text
    own = response.json()["id"]
    assert client.patch(PEOPLE + "/" + own, json=dict(display_name="OK")).status_code == 204
    items = client.get("/ownership").json()["items"]
    assert next(item for item in items if item["resource_id"] == own)["team"] == team


def test_cross_team_grant(factory: Factory) -> None:
    _, client, identifier, _ = setup_admin(factory)
    first = create_team(client, identifier)
    second = create_team(client, identifier, "Finance")
    role = client.post("/roles", headers={"X-SFTP-Team": first},
                       json=dict(name="reader", linux_group="sftp_reader")).json()["id"]
    folder = client.post("/folders", headers={"X-SFTP-Team": second},
                         json=dict(path="/sftp/a/docs", owner="sender", group="upload", mode=448)).json()["id"]
    assign(factory, ACCESS_MANAGER)
    data = dict(role_id=role, folder_id=folder, permission="read")
    response = client.post("/permission-grants", json=data)
    assert response.status_code == 201, response.text
    with factory.begin() as db:
        db.delete(db.scalars(select(Member).where(Member.team_id == second)).one())
    assert client.post("/permission-grants", json=dict(data, permission="write")).status_code == 403
    assert client.get("/ownership").json()["teams"][0]["gap"]


def test_team_onboarding(factory: Factory, inventory: None) -> None:
    _, client, identifier, _ = setup_admin(factory)
    team = create_team(client, identifier)
    assert client.put(BASE+"/defaults", json={"version": 0, "defaults": {"owner": "owner", "group": "team"}}).is_success
    assign(factory, ACCESS_MANAGER)
    path = draft(client, ALICE)
    plan = client.post(path+"/preview", json={"version": 1}).json()
    response = client.post(path+"/submit", json=dict(version=1, digest=plan["digest"], password=TEMP))
    assert response.status_code == 202, response.text
    rows = client.get("/ownership").json()["items"]
    assert {row["kind"] for row in rows} == {"folder", "account", "role", "end user"}
    assert all(row["team"] == team for row in rows)


def test_preserve_only_retained_memberships(factory: Factory) -> None:
    owner, client, identifier, roots = setup_admin(factory)
    kept = create_team(client, identifier)
    client.headers["X-SFTP-Root"] = roots[1]
    create_team(client, identifier)
    assert owner.put(f"{ADMINS}/{identifier}/roots", json={"root_ids": roots[:1]}).is_success
    with factory() as db:
        assert list(db.scalars(select(Member.team_id))) == [kept]
