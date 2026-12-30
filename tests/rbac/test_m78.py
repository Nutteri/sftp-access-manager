"""Check root-local navigation summaries against independently reviewed work."""
from tests.rbac.test_m71 import Factory
from tests.rbac.test_m75 import prepare, request_job
from tests.unit.test_admin_management_api import factory


def test_center(factory: Factory) -> None:
    client, reviewer, path, _ = prepare(factory)
    job = request_job(client, path)
    listing = "/findings?overview=true&limit=1"
    result = client.get(listing).json()
    summary = result["overview"]
    assert len(result["items"]) == 1 and result["active"] > 1
    item = client.get(path).json()["item"]
    resource = summary["resources"][item["resource_id"]]
    assert resource["count"] == 2 and resource["first"] == item["id"]
    assert summary["work"][0]["id"] == job and summary["work"][0]["mine"]
    assert not reviewer.get(listing).json()["overview"]["work"][0]["mine"]
    assert client.get("/findings", params={"resource_id": item["resource_id"]}).json()["total"] == 2
    events = client.get("/audit-events").json()
    chain = [e for e in events if e["metadata"].get("references", {}).get("job_id") == job]
    assert chain and all(e["metadata"]["references"]["finding_id"] == item["id"] for e in chain)
    roots = client.get("/auth/session").json()["roots"]
    client.headers["X-SFTP-Root"] = roots[1]["id"]
    empty = client.get(listing).json()["overview"]
    assert not empty["work"] and not empty["resources"]
    audit = client.get("/audit-events")
    assert audit.is_success and job not in audit.text and roots[0]["id"] not in audit.text


def test_finding_views_before_pagination(factory: Factory) -> None:
    client, _, path, _ = prepare(factory)
    request_job(client, path)
    views = {name: client.get("/findings", params={"view": name, "limit": 1}).json()
             for name in ("open", "drift", "coverage", "reviews", "all")}
    assert views["open"]["total"] == views["all"]["total"] == 4
    for rule in ("drift", "coverage"):
        assert views[rule]["total"] == 2 and views[rule]["items"][0]["rule"] == rule
    assert views["reviews"]["total"] == 1
    assert views["reviews"]["items"][0]["id"] == path.split("/")[-1]
    assert client.get("/findings?view=all&search=awaiting%20approval").json()["total"] == 1
    assert client.get("/findings?view=unknown").status_code == 422
