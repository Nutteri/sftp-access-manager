"""Root isolation, effective policy and credential metadata in the management overview."""
from datetime import timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.database.models import Entitlement, Job, JobAction, PermissionGrant, Role
from sftp_access_manager.identity.auth import now
from tests.integration.test_portal import ISSUE, setup
from tests.unit.test_access_requests import ALICE
from tests.unit.test_admin_management_api import TEMP, factory
from tests.unit.test_people import PEOPLE, setup_admin
from tests.unit.test_provisioning import inventory, review

URL = "/access-overview"


def first(client: TestClient) -> dict[str, Any]:
    response = client.get(URL)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return response.json()["people"][0]["accounts"][0]


def test_scoped_search_and_paths(factory: sessionmaker[Session]) -> None:
    owner, admin, _, roots = setup_admin(factory)
    assert owner.get(URL).status_code == 403
    target = admin.post("/users", json={"username":"shared"}).json()["id"]
    for name in ("alice", "bob", "unused"):
        person = admin.post(PEOPLE, json={"username":name, "password":TEMP}).json()["id"]
        if name != "unused":
            assert admin.post(f"{PEOPLE}/{person}/entitlements", json={"target_id":target}).is_success
    folder = admin.post("/folders",json={"path":"/sftp/a/data/invoices","owner":"owner","group":"team","mode":448}).json()["id"]
    for permission in ("read","write"):
        role = admin.post("/roles",json={"name":permission,"linux_group":"sftp_"+permission}).json()["id"]
        assert admin.post("/permission-grants",json={"role_id":role,"folder_id":folder,"permission":permission}).is_success
        assert admin.post(f"/users/{target}/roles/{role}",json={}).is_success
    account = first(admin)
    assert account["access"] == "active" and account["other_assignments"] == 1
    entry, = account["folders"]
    assert entry["effective"] and entry["permission"] == "write" and entry["path"] == "/data/invoices"
    assert [s["role"] for s in entry["sources"]] == ["read","write"]
    assert admin.get("/findings?overview=true").json()["overview"]["resources"][person]["count"] == 0
    grant_id = entry["sources"][1]["grant_id"]
    for kind, identifier in (("role", role), ("grant", grant_id), ("folder", folder), ("target", target)):
        scoped = admin.get(URL, params={"subject":kind, "resource_id":identifier, "limit":1}).json()
        assert scoped["total"] == 2 and len(scoped["people"]) == 1
        assert scoped["people"][0]["accounts"][0]["folders"] == [entry]
    assert admin.get(URL, params={"subject":"person","resource_id":person}).json()["people"][0]["accounts"] == []
    assert admin.get(URL+"?subject=role").status_code == 422
    for term, total in (("ALICE",1),("shared",2),("invoice",2),("write",2),("%",0)):
        assert admin.get(URL,params={"search":term}).json()["total"] == total
    assert admin.get(URL+"?state=unassigned").json()["total"] == 1
    assert admin.get(URL+"?limit=1&offset=1").json()["people"][0]["username"] == "bob"
    assert admin.get(URL+"?limit=51").status_code == 422
    with factory.begin() as db:
        db.scalars(select(PermissionGrant).join(Role).where(Role.name=="write")).one().expires_at = now()-timedelta(days=1)
    assert first(admin)["folders"][0]["permission"] == "read"
    remaining = admin.get(URL, params={"subject":"grant", "resource_id":grant_id}).json()
    path = remaining["people"][0]["accounts"][0]["folders"][0]
    assert path["permission"] == "read" and len(path["sources"]) == 1
    assert admin.get(URL+"?search=write").json()["total"] == 0
    with factory.begin() as db:
        db.scalars(select(Entitlement).order_by(Entitlement.created_at)).first().disabled_at = now()
    account = first(admin)
    assert account["access"] == "disabled" and not account["folders"][0]["effective"]
    admin.headers["X-SFTP-Root"] = roots[1]
    assert admin.get(URL,params={"subject":"target","resource_id":target}).json()["total"] == 0
    assert admin.get(URL+"?search=invoice").json() == {"root":"/sftp/b","total":0,"people":[]}


def test_key_metadata_and_removal(factory: sessionmaker[Session]) -> None:
    admin, client, path, settings, _ = setup(factory)
    admin.app.state.settings = settings
    assert client.get(URL).status_code == 403
    assert first(admin)["credential"]["status"] == "none"
    key = client.post(path,json=ISSUE).json()
    account = first(admin)
    assert account["credential"]["status"] == "approval"
    assert account["credential"]["fingerprint"] == key["fingerprint"]
    response = admin.get(URL)
    for forbidden in ("sealed","private_key","public_key","ssh-rsa","password","key_id","SFTP1:"):
        assert forbidden not in response.text
    with factory.begin() as db:
        action = db.scalars(select(JobAction)).one()
        action.approved = True
        action.apply_status = "applied"
        action.applied_at = now()
    assert first(admin)["credential"]["status"] == "ready"
    assert client.post(path+"/"+key["key_id"]+"/download",json=ISSUE).is_success
    assert first(admin)["credential"]["status"] == "downloaded"
    assert client.post(path+"/"+key["key_id"]+"/revoke",json={"confirm":"alice"}).is_success
    account = first(admin)
    assert account["credential"]["status"] == "revoked" and account["removals"][0]["waiting"] == 0


def test_pending_policy_is_not_effective(factory: sessionmaker[Session], inventory: None) -> None:
    _, admin, _, _ = setup_admin(factory)
    path, body = review(admin,ALICE)
    assert admin.post(path+"/submit",json=body).is_success
    account = first(admin)
    assert account["access"] == "provisioning" and not account["folders"][0]["effective"]
    assert account["provisioning"]["waiting"] == account["provisioning"]["total"] == 6
    with factory.begin() as db:
        db.scalars(select(Job)).one().status = "failed"
    assert first(admin)["access"] == "blocked"
    with factory.begin() as db:
        db.scalars(select(Job)).one().status = "succeeded"
    assert first(admin)["folders"][0]["effective"]


def test_personal_folder_projection(factory: sessionmaker[Session]) -> None:
    admin, portal, path, _, _ = setup(factory, "automatic")
    with factory() as db:
        target_id = db.scalar(select(Entitlement.target_id))
    folder = admin.post("/folders", json={"path":"/sftp/a/data","owner":"owner","group":"team","mode":448}).json()["id"]
    for permission in ("read", "write"):
        role = admin.post("/roles", json={"name":permission,"linux_group":"sftp_"+permission}).json()["id"]
        assert admin.post("/permission-grants", json={"role_id":role,"folder_id":folder,"permission":permission}).is_success
        assert admin.post(f"/users/{target_id}/roles/{role}", json={}).is_success
    result = portal.post(path, json=ISSUE).json()
    assert result["access"] == "active" and not result["awaiting_approval"]
    assert result["folders"] == [{"path":"/data","permission":"write","changes_at":None}]
    url = "/api/portal/me"
    change = now() + timedelta(days=2)
    with factory.begin() as db:
        db.scalars(select(PermissionGrant).join(Role).where(Role.name == "write")).one().expires_at = change
    folder_view = portal.get(url).json()["targets"][0]["folders"][0]
    assert folder_view["changes_at"] == change.isoformat() + "Z"
    with factory.begin() as db:
        db.scalar(select(Entitlement)).expires_at = now() + timedelta(hours=12)
    assert portal.get(url).json()["targets"][0]["folders"][0]["changes_at"] is None
    with factory.begin() as db:
        db.scalar(select(Role).where(Role.name == "write")).enabled = False
    assert portal.get(url).json()["targets"][0]["folders"][0]["permission"] == "read"
    with factory.begin() as db:
        db.scalar(select(Entitlement)).expires_at = now() - timedelta(hours=1)
    account = portal.get(url).json()["targets"][0]
    assert account["access"] == "expired" and account["folders"] == []
