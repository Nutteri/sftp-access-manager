"""M2 workflows through real authentication and selected-root enforcement."""
from datetime import timedelta

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.drift import authorized_keys_sync_action
from sftp_access_manager.core.individual_key_guard import individual_key_refusal
from sftp_access_manager.database.models import (
    AdministratorRoot, EndUserRoot, Entitlement, InboundAuthorizedKey, PasswordCredential, Principal, User,
)
from sftp_access_manager.database.repositories import InboundAuthorizedKeyRepository
from sftp_access_manager.identity.auth import now
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.identity.entitlements import expire_due
from tests.unit.test_admin_management_api import TEMP, PASSWORD, activate, browser, factory, login

ADMINS = "/identity/administrators"
PEOPLE = "/identity/end-users"


def setup_admin(factory: sessionmaker[Session]) -> tuple[TestClient, TestClient, str, list[str]]:
    owner = browser(factory)
    roots = [r["id"] for r in activate(owner, "bootstrap")["roots"]]
    result = owner.post(ADMINS, json=dict(username="admin", password=TEMP, root_ids=roots))
    alice = browser(factory)
    activate(alice, "admin")
    alice.headers["X-SFTP-Root"] = roots[0]
    return owner, alice, result.json()["id"], roots


def test_two_stage_administrator(factory: sessionmaker[Session]) -> None:
    owner, admin, identifier, roots = setup_admin(factory)
    path = ADMINS + "/" + identifier + "/lifecycle/"
    confirm = {"confirm": "admin"}
    assert admin.post(path + "disable", json=confirm).status_code == 403
    assert owner.post(path + "delete", json=confirm).status_code == 409
    assert owner.post(path + "disable", json={"confirm": "wrong"}).status_code == 409
    assert owner.post(path + "disable", json=confirm).status_code == 200
    assert admin.get("/users").status_code == 401
    assert owner.post(path + "restore", json=confirm).status_code == 200
    assert len(login(admin, "admin", PASSWORD)["roots"]) == 2
    assert admin.get("/users").status_code == 200
    assert owner.post(path + "disable", json=confirm).status_code == 200
    assert owner.post(path + "delete", json=confirm).status_code == 200
    assert owner.post(path + "restore", json=confirm).status_code == 404
    assert owner.get(ADMINS).json() == []
    with factory() as db:
        assert db.get(Principal, identifier).deleted_at
        assert not db.get(PasswordCredential, identifier)
        assert not db.get(AdministratorRoot, (identifier, roots[0]))


def test_people_and_individual_revocation(factory: sessionmaker[Session]) -> None:
    owner, admin, _, roots = setup_admin(factory)
    assert owner.get(PEOPLE).status_code == 403
    target = admin.post("/users", json={"username": "shared"}).json()["id"]
    blocked = admin.post("/users", json={"username": "blocked", "enabled": False}).json()["id"]
    people = []
    second = admin.post("/users", json={"username": "second"}).json()["id"]
    grants = []
    for name in ("ann", "ben"):
        result = admin.post(PEOPLE, json=dict(username=name, password=TEMP))
        assert result.status_code == 201, result.text
        people.append(result.json()["id"])
        path = PEOPLE + "/" + people[-1] + "/entitlements"
        assert admin.post(path, json={"target_id": blocked}).status_code == 409
        if grants:
            assert admin.post(path, json={"target_id": target}).status_code == 409
        grant = admin.post(path, json={"target_id": second if grants else target})
        assert grant.status_code == 201, grant.text
        assert grant.json()["effective"]
        grants.append(grant.json()["id"])
        assert admin.post(path, json={"target_id": target}).status_code == 409
    portal = browser(factory)
    login(portal, "ann", TEMP, "portal")
    assert portal.get(PEOPLE).status_code == 403
    person = PEOPLE + "/" + people[0]
    lifecycle = person + "/lifecycle/"
    confirm = dict(confirm="ann")
    admin.headers["X-SFTP-Root"] = roots[1]
    assert admin.get(PEOPLE).json() == []
    assert admin.post(lifecycle + "disable", json=confirm).status_code == 404
    other = admin.post("/users", json={"username": "other"}).json()["id"]
    admin.headers["X-SFTP-Root"] = roots[0]
    assert admin.post(person + "/entitlements", json=dict(target_id=other)).status_code == 409
    assert admin.post(lifecycle + "delete", json=confirm).status_code == 409
    with factory.begin() as db:
        bind_worker(db, "/sftp/a")
        keys = [InboundAuthorizedKeyRepository(db).create(
            user_id=second if i else target, entitlement_id=gid, public_key="ssh-ed25519 AAA" + str(i), fingerprint="fp" + str(i)
        ) for i, gid in enumerate(grants)]
        stale = authorized_keys_sync_action(db.get(User, target), keys[:1])
    response = admin.post(lifecycle + "disable", json=confirm)
    assert response.status_code == 200, response.text
    job = response.json()["removal_jobs"][0]
    assert admin.get("/jobs/" + job).status_code == 200
    assert portal.get("/auth/session").status_code == 401
    with factory() as db:
        bind_worker(db, "/sftp/a")
        assert not db.get(InboundAuthorizedKey, keys[0].id).enabled
        assert db.get(InboundAuthorizedKey, keys[1].id).authorized
        assert individual_key_refusal(db, stale)
    assert admin.post(lifecycle + "restore", json=confirm).status_code == 200
    link = person + "/entitlements/" + grants[0] + "/"
    assert not admin.get(PEOPLE).json()[0]["entitlements"][0]["effective"]
    assert admin.post(link + "restore", json=dict(confirm="shared")).status_code == 200
    assert admin.post(link + "delete", json=dict(confirm="shared")).status_code == 409
    assert admin.post(link + "disable", json=dict(confirm="shared")).status_code == 200
    assert admin.post(link + "delete", json=dict(confirm="shared")).status_code == 200
    assert admin.post(lifecycle + "disable", json=confirm).status_code == 200
    assert admin.post(lifecycle + "delete", json=confirm).status_code == 200
    assert admin.post(lifecycle + "restore", json=confirm).status_code == 404
    with factory() as db:
        assert not db.get(EndUserRoot, people[0])
        assert not db.get(PasswordCredential, people[0])
        assert db.get(Entitlement, grants[0]).deleted_at
        assert db.get(Entitlement, grants[1]).effective
        assert db.get(User, target).enabled


def test_end_user_reset_and_expiry(factory: sessionmaker[Session]) -> None:
    _, admin, _, _ = setup_admin(factory)
    identifier = admin.post(PEOPLE, json=dict(username="human", password=TEMP)).json()["id"]
    person = PEOPLE + "/" + identifier
    portal = browser(factory)
    login(portal, "human", TEMP, "portal")
    assert admin.post(person + "/reset", json=dict(password=PASSWORD)).status_code == 204
    assert portal.get("/auth/session").status_code == 401
    assert login(portal, "human", PASSWORD, "portal")["must_change"]
    target = admin.post("/users", json={"username": "uploads"}).json()["id"]
    path = person + "/entitlements"
    assert admin.post(path, json=dict(target_id=target, expires_at="2001-01-01T00:00:00Z")).status_code == 409
    response = admin.post(path, json=dict(target_id=target, expires_at="2099-01-01T00:00:00Z"))
    with factory.begin() as db:
        bind_worker(db, "/sftp/a")
        grant = db.get(Entitlement, response.json()["id"])
        grant.expires_at = now() - timedelta(seconds=1)
        db.flush()
        assert not grant.effective
        assert expire_due(db) == 1
        assert expire_due(db) == 0
    successor = admin.post(PEOPLE, json=dict(username="successor", password=TEMP)).json()["id"]
    assert admin.post(f"{PEOPLE}/{successor}/entitlements", json={"target_id": target}).status_code == 409
    assert admin.post(path + "/" + grant.id + "/restore", json=dict(confirm="uploads")).status_code == 409


def test_direct_root_guard_and_target_retirement(factory: sessionmaker[Session]) -> None:
    from sftp_access_manager.database.repositories import UserRepository
    from sftp_access_manager.identity.boundary import BoundaryViolation

    _, admin, admin_id, roots = setup_admin(factory)
    person = admin.post(PEOPLE, json=dict(username="person", password=TEMP)).json()["id"]
    target = admin.post("/users", json={"username": "recipient"}).json()["id"]
    result = admin.post(PEOPLE + "/" + person + "/entitlements", json=dict(target_id=target))
    grant_id = result.json()["id"]
    with factory() as db:
        bind_worker(db, "/sftp/b")
        foreign = UserRepository(db).create(username="outside")
        db.add(Entitlement(root_id=roots[1], principal_id=person, target_id=foreign.id,
                           target_name=foreign.username, created_by_id=admin_id))
        with pytest.raises(BoundaryViolation):
            db.flush()
    with factory.begin() as db:
        bind_worker(db, "/sftp/a")
        user = db.get(User, target)
        user.enabled = False
        db.flush()
        assert not db.get(Entitlement, grant_id).effective
        UserRepository(db).delete(user)
        replacement = UserRepository(db).create(username="recipient")
        assert replacement.id != target
    with factory() as db:
        grant = db.get(Entitlement, grant_id)
        assert grant.disabled_at and not grant.target_id and not grant.effective
    prop = "Unlinked assignment " + grant_id
    assert prop not in admin.get("/resource-health").text
    # A broken link without retirement evidence must remain visible.
    with factory.begin() as db:
        db.get(Entitlement, grant_id).disabled_at = None
    assert prop in admin.post("/resource-health/refresh").text
    with factory.begin() as db:
        from sftp_access_manager.identity.auth import now
        db.get(Entitlement, grant_id).disabled_at = now()
    report = admin.post("/resource-health/refresh")
    assert report.is_success and prop not in report.text
    from sqlalchemy import select
    from sftp_access_manager.database.models import Finding
    with factory() as db:
        alert, = [f for f in db.scalars(select(Finding)) if f.comparison["property"] == prop]
        assert alert.state == "resolved" and not alert.active_key


def test_policy_is_scoped_and_versioned(factory: sessionmaker[Session]) -> None:
    _, admin, _, roots = setup_admin(factory)
    person = admin.post(PEOPLE, json=dict(username="person", password=TEMP)).json()
    path = f"{PEOPLE}/{person['id']}/enrollment-policy"
    change = dict(enrollment_policy="manual", policy_revision=person["policy_revision"], reason="Require review")
    assert admin.post(path, json={**change, "reason": "  "}).status_code == 422
    assert admin.post(path, json=change, headers={"X-SFTP-Root": roots[1]}).status_code == 404
    assert admin.post(path, json=change).status_code == 200
    assert admin.post(path, json={**change, "policy_revision": 2, "enrollment_policy": "automatic"}).status_code == 200
    assert admin.post(path, json=change).status_code == 409
    assert admin.get(PEOPLE).json()[0]["policy_revision"] == 3


def test_exclusive_assignment_and_key_boundary(factory: sessionmaker[Session]) -> None:
    from sqlalchemy.exc import IntegrityError

    _, admin, actor, roots = setup_admin(factory)
    alice, bob = [admin.post(PEOPLE, json=dict(username=name, password=TEMP)).json()["id"]
                  for name in ("alice", "bob")]
    for name in ("first", "second"):
        target = admin.post("/users", json={"username": name}).json()["id"]
        assert admin.post(f"{PEOPLE}/{alice}/entitlements", json={"target_id": target}).status_code == 201
        key = {"public_key": "ssh-ed25519 AAAA", "fingerprint": "test"}
        assert admin.post(f"/users/{target}/authorized-keys", json=key).status_code == 409
    with factory() as db:
        db.add(Entitlement(root_id=roots[0], principal_id=bob, target_id=target,
                           target_name="second", created_by_id=actor))
        with pytest.raises(IntegrityError):
            db.flush()
