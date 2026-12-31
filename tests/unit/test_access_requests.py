from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker
import pytest

from sftp_access_manager.core.onboarding import Intent, suggest
from sftp_access_manager.database.models import AuditEvent, Job, User
from tests.unit.test_admin_management_api import TEMP, factory
from tests.unit.test_people import PEOPLE, setup_admin

BASE = "/access-requests"
ALICE = {"new_person": "alice", "access": [{"new_path": "/data/invoices", "permission": "write"}]}


def draft(client: TestClient, intent: dict[str, object]) -> str:
    response = client.post(BASE, json={"intent": intent})
    assert response.status_code == 201, response.text
    return BASE + "/" + response.json()["id"]


def test_private_draft_lifecycle_and_preview(factory: sessionmaker[Session]) -> None:
    owner, client, _, roots = setup_admin(factory)
    assert owner.get(BASE).status_code == 403
    assert client.get(BASE + "/options").json()["defaults"]["enrollment_policy"] == "automatic"
    path = draft(client, {})
    assert client.post(path + "/preview", json={"version": 1}).status_code == 409
    payload = {"version": 1, "intent": ALICE}
    assert client.put(path, json=payload).json()["version"] == 2
    assert client.put(path, json=payload).status_code == 409
    response = client.post(path + "/preview", json={"version": 2})
    assert response.status_code == 200, response.text
    plan = response.json()
    assert plan["target"] == "alice_sftp" and plan["access"][0]["linux_group"] == "sftp_invoices_rw"
    assert plan["access"][0]["new_folder"]["mode"] == "0700"
    assert not plan["blockers"]
    assert plan["digest"] == client.post(path + "/preview", json={"version": 2}).json()["digest"]
    assert client.get(PEOPLE).json() == []
    with factory() as db:
        assert not db.scalar(select(Job)) and not db.scalar(select(User))
        assert db.scalar(select(AuditEvent).where(AuditEvent.action == "access_request_previewed"))
    client.headers["X-SFTP-Root"] = roots[1]
    assert client.get(BASE).json() == []
    assert client.get(path).status_code == 404
    assert client.post(path + "/cancel", json={"version": 2}).status_code == 404
    client.headers["X-SFTP-Root"] = roots[0]
    assert client.post(path + "/cancel", json={"version": 2}).json()["status"] == "cancelled"
    assert client.put(path, json=dict(payload, version=3)).status_code == 409
    assert client.post(path + "/preview", json={"version": 3}).status_code == 409


def test_defaults_and_reference_isolation(factory: sessionmaker[Session]) -> None:
    _, client, _, roots = setup_admin(factory)
    body = {"version": 0, "defaults": {"parent": "/drop", "enrollment_policy": "manual"}}
    assert client.put(BASE + "/defaults", json=body).status_code == 200
    assert client.put(BASE + "/defaults", json=body).status_code == 409
    request = {"client_ref": "batch1.1", "intent": ALICE}
    result = client.post(BASE, json=request)
    assert result.status_code == 201
    assert client.post(BASE, json=request).status_code == 409
    assert client.post(BASE + "/" + result.json()["id"] + "/preview", json={"version": 1}).status_code == 409
    invalid = client.post(BASE, json={"intent": {"password": TEMP}})
    assert invalid.status_code == 422 and TEMP not in invalid.text
    client.headers["X-SFTP-Root"] = roots[1]
    assert client.get(BASE + "/options").json()["version"] == 0
    assert client.post(BASE, json=request).status_code == 201


def test_dedicated_target_reuse(factory: sessionmaker[Session]) -> None:
    _, client, _, roots = setup_admin(factory)
    person = client.post(PEOPLE, json={"username": "bob", "password": TEMP}).json()
    assert person["enrollment_policy"] == "automatic"
    target = client.post("/users", json={"username": "shared"}).json()["id"]
    role = client.post("/roles", json={"name": "team", "linux_group": "sftp_team"}).json()["id"]
    folder = client.post("/folders", json={"path": "/sftp/a/data/invoices", "owner": "bob",
                                         "group": "team", "mode": 448}).json()["id"]
    assert client.post("/permission-grants", json={"folder_id": folder, "role_id": role,
                                                 "permission": "write"}).status_code == 201
    intent = {"new_person": "alice", "access": [{"folder_id": folder, "permission": "write"}]}
    path = draft(client, intent)
    assert client.post(path + "/preview", json={"version": 1}).json()["access"][0]["role_id"] == role
    bad = draft(client, {"new_person": "eve", "access": [
        {"folder_id": folder, "role_id": role, "permission": "read"}]})
    assert client.post(bad + "/preview", json={"version": 1}).status_code == 409
    assert client.post("/users/" + target + "/roles/" + role, json={}).is_success
    shared = draft(client, dict(intent, target_id=target))
    result = client.post(shared + "/preview", json={"version": 1}).json()
    assert result["existing_end_users"] == 0 and result["inherited"] == {"/data/invoices": "write"}
    assert result["warnings"] and result["access"][0]["operation"] == "inherited"
    assert client.post(PEOPLE + "/" + person["id"] + "/entitlements", json={"target_id": target}).is_success
    assert client.post(shared + "/preview", json={"version": 1}).status_code == 409
    assert not client.get(BASE + "/options").json()["targets"]
    client.headers["X-SFTP-Root"] = roots[1]
    foreign = draft(client, dict(intent, target_id=target))
    assert client.post(foreign + "/preview", json={"version": 1}).status_code == 409
    assert not client.get(BASE + "/options").json()["roles"]


@pytest.mark.parametrize("path", ["/", "/data/../x", "/data//x", "relative", "/data/.", "/data/x/"])
def test_noncanonical_path(path: str) -> None:
    with pytest.raises(ValueError):
        Intent.model_validate({"access": [{"new_path": path, "permission": "read"}]})


def test_deterministic_names() -> None:
    first = suggest("1 Alice@company", "_sftp", 32, set(), "a")
    second = suggest("1 Alice@company", "_sftp", 32, {first}, "a")
    assert first != second and len(second) <= 32
    assert second == suggest("1 Alice@company", "_sftp", 32, {first}, "a")


def test_policy_preview_and_duplicate_paths(factory: sessionmaker[Session]) -> None:
    _, client, _, _ = setup_admin(factory)
    defaults = {"owner": "folderowner", "group": "foldergroup", "enrollment_policy": "manual"}
    assert client.put(BASE + "/defaults", json={"version": 0, "defaults": defaults}).is_success
    path = draft(client, ALICE)
    initial = client.post(path + "/preview", json={"version": 1}).json()
    assert initial["blockers"] == [] and initial["enrollment_policy"] == "manual"
    assert initial["access"][0]["new_folder"]["owner"] == "sftpm-worker"
    assert client.put(BASE + "/defaults", json={"version": 1, "defaults": dict(defaults, mode="0750")}).is_success
    assert client.post(path + "/preview", json={"version": 1}).json()["digest"] != initial["digest"]
    for access in [[{"new_path": "/data/docs", "permission": "read"}] * 2,
                   [{"new_path": "/data/docs", "permission": "read", "expires_at": "2000-01-01T10:00:00Z"}]]:
        invalid = draft(client, {"new_person": "alice", "access": access})
        assert client.post(invalid + "/preview", json={"version": 1}).status_code == 409


def test_managed_folder_defaults(factory: sessionmaker[Session]) -> None:
    _, admin, _, _ = setup_admin(factory)
    body = {"path": "/sftp/a/data/managed", "description": "Transfers"}
    assert admin.post("/folders", json={**body, "mode": 511}).status_code == 422
    folder = admin.post("/folders", json=body).json()
    assert folder["owner"] == folder["group"] == "sftpm-worker"
    assert folder["mode"] == 0o700
