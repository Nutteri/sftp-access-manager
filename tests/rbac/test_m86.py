from tests.rbac.test_m71 import Factory
from tests.rbac.test_m72 import create_team
from tests.rbac.test_m75 import prepare, request_job
from tests.unit.test_admin_management_api import factory
from tests.unit.test_people import setup_admin


def test_audit_search(factory: Factory) -> None:
    _, client, actor, roots = setup_admin(factory)
    team = create_team(client, actor)
    client.headers["X-SFTP-Team"] = team
    for name in ("invoices", "uploads"):
        assert client.post("/roles", json={"name": name, "linux_group": "sftp_" + name}).is_success
    url = "/audit-events?view=Configuration&action=policy.role.created&limit=1"
    result = client.get(url)
    assert result.is_success, result.text
    page = result.json()
    assert page["counts"]["Configuration"] == 2 and len(page["items"]) == 1
    item = page["items"][0]
    assert item["details"]["responsibility"][0]["name"] == "Operations"
    assert item["details"]["after"]["name"] == "uploads"
    assert client.get(url+"&offset=1").json()["items"][0]["id"] != item["id"]
    assert client.get(url+"&resource=%25").json()["items"] == []
    assert client.get(url+"&resource=invoices").json()["counts"]["All events"] == 1
    assert client.get(url+"&start=2025-01-01").status_code == 422
    assert client.get(url+"&end=2001-01-01T00:00:00Z").json()["items"] == []
    assert client.get("/audit-events?view=Administrative").json()["counts"]["Administrative"] >= 1
    client.headers["X-SFTP-Root"] = roots[1]
    other = client.get(url).json()
    assert not other["items"] and "policy.role.created" not in other["event_types"]


def test_exact_trace(factory: Factory) -> None:
    client, _, path, _ = prepare(factory)
    job = request_job(client, path)
    url = "/audit-events?view=All%20events&trace=" + job
    events = client.get(url).json()["items"]
    assert any(e["target_id"] == path.split("/")[-1] for e in events)
    assert not client.get(url[:-1]).json()["items"]
    assert isinstance(client.get("/audit-events").json(), list)
