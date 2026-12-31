"""Exercise identity boundaries through production dependencies over HTTPS."""
from collections.abc import Iterator
from datetime import timedelta

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sftp_access_manager.api.app import create_app
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.models import (
    AuditEvent, EndUserRoot, LoginSession, ManagedSftpRoot, PasswordCredential, Principal,
)
from sftp_access_manager.database.repositories import PrincipalRepository
from sftp_access_manager.identity.auth import now, set_password
from sftp_access_manager.identity.provisioning import install

TEMP = "temporary phrase for tests"
PASSWORD = "a different password for tests"


@pytest.fixture()
def factory() -> Iterator[sessionmaker[Session]]:
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    maker = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with maker.begin() as db:
        install(db, ["/sftp/a", "/sftp/b"], "bootstrap", TEMP)
    yield maker
    engine.dispose()


def browser(factory: sessionmaker[Session]) -> TestClient:
    return TestClient(create_app(session_factory=factory), base_url="https://testserver",
                      headers={"X-SFTP-Login": "1"})


def login(client: TestClient, username: str, password: str, plane: str = "management") -> dict:
    response = client.post("/auth/login", json=dict(username=username, password=password, plane=plane))
    assert response.status_code == 200, response.text
    data = response.json()
    client.headers["X-CSRF-Token"] = data["csrf_token"]
    return data


def activate(client: TestClient, name: str) -> dict:
    assert login(client, name, TEMP)["must_change"]
    assert client.get("/identity/administrators").status_code == 403
    assert client.get("/users").status_code == 403
    assert client.post("/auth/password", json=dict(current_password=TEMP, password=PASSWORD)).status_code == 204
    assert client.get("/auth/session").status_code == 401
    return login(client, name, PASSWORD)


def test_installer_is_idempotent_and_protected(factory: sessionmaker[Session]) -> None:
    with factory.begin() as db:
        actor = install(db, ["/sftp/a"], "bootstrap", PASSWORD)
        assert not actor.administrative_role_assignments
        assert TEMP not in db.get(PasswordCredential, actor.id).verifier
        with pytest.raises(ValueError, match="overlap"):
            install(db, ["/sftp"], "bootstrap", PASSWORD)
        with pytest.raises(ValueError, match="different"):
            install(db, ["/sftp/a"], "other", PASSWORD)
    with pytest.raises(IntegrityError), factory.begin() as db:
        PrincipalRepository(db).create(username="second", principal_type="superuser")
    activate(browser(factory), "bootstrap")


def test_delegation_and_isolation(factory: sessionmaker[Session]) -> None:
    owner = browser(factory)
    profile = activate(owner, "bootstrap")
    assert owner.get("/users").status_code == 403
    assert owner.post("/admin/principals", json={}).status_code == 404
    a, b = [root["id"] for root in profile["roots"]]
    url = "/identity/administrators"
    payload = dict(username="alice", password=TEMP, root_ids=[a, b])
    for change in (dict(root_ids=[]), dict(root_ids=["unknown"]), dict(principal_type="superuser")):
        assert owner.post(url, json=payload | change).status_code == 422
    response = owner.post(url, json=payload)
    assert response.status_code == 201, response.text
    assert TEMP not in response.text
    identifier = response.json()["id"]
    assert owner.post(url, json=payload).status_code == 409
    alice = browser(factory)
    activate(alice, "alice")
    assert alice.get(url).status_code == 403
    assert alice.get("/roles").status_code == 403
    alice.headers["X-SFTP-Root"] = a
    role = alice.post("/roles", json={"name": "upload", "linux_group": "upload"})
    assert role.status_code == 201, role.text
    assert len(alice.get("/roles").json()) == 1
    folder = alice.post("/folders", json=dict(path="/sftp/a/docs", owner="sender", group="upload", mode=488))
    assert folder.status_code == 201, folder.text
    folder_id = folder.json()["id"]
    user = alice.post("/users", json=dict(username="sender", sftp_root_folder_id=folder_id))
    assert user.status_code == 201, user.text
    assert alice.post("/users/" + user.json()["id"] + "/roles/" + role.json()["id"]).status_code == 200
    assert alice.get("/users").json()[0]["sftp_root_path"] == "/sftp/a/docs"
    job = alice.post("/jobs/plan", json={})
    assert job.status_code == 201, job.text
    assert alice.get("/jobs").json()
    alice.headers["X-SFTP-Root"] = b
    assert alice.get("/jobs").json() == []
    assert alice.get("/users").json() == []
    assert alice.get("/folders").json() == []
    scoped = alice.get("/audit-events").json()
    assert [row["action"] for row in scoped] == ["administrator.delegation"]
    assert scoped[0]["details"]["after"]["root_id"] == b and a not in str(scoped)
    assert alice.get("/inventory/authorized-keys?username=sender").status_code == 404
    assert alice.post("/users", json=dict(username="other", sftp_root_folder_id=folder_id)).status_code == 404
    assert alice.get("/inventory/filesystem?path=/sftp/a").status_code == 403
    assert alice.get("/roles").json() == []
    assert alice.get("/roles/" + role.json()["id"]).status_code == 404
    assert alice.post("/jobs/plan", json={"managed_root": "/sftp/a"}).status_code == 403
    assert owner.put(f"{url}/{identifier}/roots", json={"root_ids": [a]}).status_code == 200
    assert alice.get("/auth/session").status_code == 401
    login(alice, "alice", PASSWORD)
    assert alice.get("/roles").status_code == 403
    alice.headers["X-SFTP-Root"] = a
    assert len(alice.get("/roles").json()) == 1
    assert owner.post(f"{url}/{identifier}/reset", json={"password": TEMP}).status_code == 204
    assert alice.get("/auth/session").status_code == 401
    assert login(alice, "alice", TEMP)["must_change"]
    with factory.begin() as db:
        principal = db.get(Principal, identifier)
        PrincipalRepository(db).disable(principal)
        assert not db.scalar(select(LoginSession).filter_by(principal_id=identifier))


def test_csrf_logout_expiry_and_throttling(factory: sessionmaker[Session]) -> None:
    client = browser(factory)
    login(client, "bootstrap", TEMP)
    assert client.post("/auth/logout", headers={"X-CSRF-Token": "bad"}).status_code == 403
    assert client.post("/auth/logout").status_code == 204
    assert client.get("/auth/session").status_code == 401
    for field in ("expires_at", "idle_until"):
        login(client, "bootstrap", TEMP)
        with factory.begin() as db:
            for row in db.scalars(select(LoginSession)):
                setattr(row, field, now() - timedelta(seconds=1))
        assert client.get("/auth/session").status_code == 401
    for password in ["wrong"] * 5 + [TEMP]:
        response = client.post("/auth/login", json=dict(username="bootstrap", password=password, plane="management"))
        assert response.status_code == 401
    with factory() as db:
        from sftp_access_manager.identity.protection import restrictions
        credential = db.scalar(select(PasswordCredential))
        assert credential.locked_until is None
        assert "source" in restrictions(credential, now())
        assert db.scalar(select(AuditEvent).filter_by(result="denied"))


def test_single_root_portal_only(factory: sessionmaker[Session]) -> None:
    with factory.begin() as db:
        end = PrincipalRepository(db).create(username="end", principal_type="end_user")
        set_password(db, end, TEMP, temporary=False)
        a, b = db.scalars(select(ManagedSftpRoot.id))
        db.add(EndUserRoot(principal_id=end.id, root_id=a))
    with pytest.raises(IntegrityError), factory.begin() as db:
        db.add(EndUserRoot(principal_id=end.id, root_id=b))
    client = browser(factory)
    assert client.post("/auth/login", json=dict(username="end", password=TEMP, plane="management")).status_code == 401
    login(client, "end", TEMP, "portal")
    assert client.get("/users").status_code == 403
    assert client.get("/identity/administrators").status_code == 403


def test_single_customer_adoption() -> None:
    from sftp_access_manager.database.repositories import FolderRepository
    from sftp_access_manager.identity.provisioning import adopt_single_root
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        item = FolderRepository(db).create(path="/srv/sftp/data", owner="root", group="sftp", mode=0o750)
        install(db, ["/srv/sftp"], "bootstrap", TEMP)
        assert not item.root_id
        with pytest.raises(ValueError):
            adopt_single_root(db, "/other")
        adopt_single_root(db, "/srv/sftp")
        assert item.root_id == db.scalar(select(ManagedSftpRoot.id))


def test_worker_bounds_and_direct_foreign_keys(factory: sessionmaker[Session]) -> None:
    from sftp_access_manager.database.models import Job, User
    from sftp_access_manager.database.repositories import FolderRepository
    from sftp_access_manager.identity.boundary import BoundaryViolation, bind_job, bind_worker
    with factory.begin() as db:
        bind_worker(db, "/sftp/a")
        folder = FolderRepository(db).create(path="/sftp/a/data", managed_root="/sftp/a",
                                             owner="sender", group="upload", mode=0o750)
        job = Job(kind="plan", payload={"managed_root": "/sftp/a"})
        db.add(job)
    with factory() as db:
        with pytest.raises(BoundaryViolation):
            bind_job(db, db.get(Job, job.id), ("/sftp/b",))
    with factory() as db:
        with pytest.raises(BoundaryViolation):
            bind_worker(db, "/sftp")
        bind_worker(db, "/sftp/b")
        db.add(User(username="foreign_link", sftp_root_folder_id=folder.id))
        with pytest.raises(BoundaryViolation):
            db.flush()


def test_recovery_revokes_existing_session(factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    from sftp_access_manager.identity import install as installer
    client = browser(factory)
    activate(client, "bootstrap")
    monkeypatch.setattr(sys, "argv", ["install", "--recover", "--username", "bootstrap"])
    monkeypatch.setattr(installer, "getpass", lambda prompt: TEMP)
    monkeypatch.setattr(installer, "build_engine_from_settings", lambda settings: factory.kw["bind"])
    installer.main()
    assert client.get("/auth/session").status_code == 401
    assert login(client, "bootstrap", TEMP)["must_change"]
