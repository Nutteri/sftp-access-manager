"""Portal issuance through authenticated management approval and a simulated Linux worker."""
from base64 import b64encode
from datetime import timedelta
import secrets

from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.api.app import create_app
from sftp_access_manager.config.settings import Settings
from sftp_access_manager.database.models import AuditEvent, Job, JobAction
from sftp_access_manager.database.models.ssh_key import PortalCredential
from sftp_access_manager.identity.auth import now
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.identity.credentials import expire_credentials
from sftp_access_manager.worker.apply import WorkerApplyService
from tests.integration.test_operational_workflow import StatefulOperationalExecutor
from tests.unit.test_admin_management_api import PASSWORD, TEMP, factory, login
from tests.unit.test_people import PEOPLE, setup_admin

PHRASE = "a separate local key passphrase"
ISSUE = {"password": PASSWORD}
ROOT = "/sftp/a"
ME = "/api/portal/me"


def portal(factory: sessionmaker[Session], settings: Settings, name: str) -> TestClient:
    client = TestClient(create_app(session_factory=factory, settings=settings), base_url="https://testserver",
                        headers={"X-SFTP-Login": "1"})
    login(client, name, TEMP, "portal")
    assert client.get(ME).status_code == 403
    assert client.post("/auth/password", json=dict(password=PASSWORD, current_password=TEMP)).status_code == 204
    login(client, name, PASSWORD, "portal")
    return client


def setup(factory: sessionmaker[Session], policy: str = "manual") -> tuple[TestClient, TestClient, str, Settings, str]:
    _, admin, _, _ = setup_admin(factory)
    person = admin.post(PEOPLE, json=dict(username="person", password=TEMP, enrollment_policy=policy)).json()["id"]
    target = admin.post("/users", json=dict(username="alice")).json()["id"]
    grant = admin.post(f"{PEOPLE}/{person}/entitlements", json=dict(target_id=target)).json()["id"]
    settings = Settings(portal_host="sftp.example.test", portal_port=2222,
                        portal_wrapping_key=b64encode(secrets.token_bytes(32)).decode())
    client = portal(factory, settings, "person")
    return admin, client, f"/api/portal/targets/{grant}/keys", settings, person


def apply(factory: sessionmaker[Session], admin: TestClient, job: str, executor: StatefulOperationalExecutor) -> None:
    with factory() as db:
        action = db.scalar(select(JobAction).where(JobAction.job_id == job))
        assert action.approval_required and not action.approved
        assert PHRASE not in str(action.action)
        path = f"/jobs/{job}/actions/{action.id}/approve"
    result = admin.post(path, json={"reason":"Review individual key","actor":"operator"})
    assert result.status_code == 200, result.text
    apply_reviewed(factory, job, executor)


def apply_reviewed(factory: sessionmaker[Session], job: str, executor: StatefulOperationalExecutor) -> None:
    with factory() as db:
        bind_worker(db, ROOT)
        action = db.scalars(select(JobAction).where(JobAction.job_id == job)).one()
        assert action.approved
        summary = WorkerApplyService(db, executor=executor, managed_roots=(ROOT,),
                                     real_execution_enabled=True).apply_approved_job_actions(job, actor="worker")
        assert db.get(JobAction, action.id).apply_status == "applied", summary


def test_portal_key_roundtrip(factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch) -> None:
    admin, client, path, settings, person = setup(factory)
    assert admin.get(ME).status_code == 403
    assert client.get("/users").status_code == 403
    assert client.get(ME, headers={"X-SFTP-Root": "other"}).status_code == 403
    assert client.get(ME).json()["port"] == 2222
    assert client.post(path, json=ISSUE, headers={"X-CSRF-Token":"wrong"}).status_code == 403
    invalid = client.post(path, json=ISSUE | {"passphrase": PHRASE})
    assert invalid.status_code == 422 and PHRASE not in invalid.text
    response = client.post(path, json=ISSUE)
    assert response.status_code == 201, response.text
    assert response.json()["awaiting_approval"] is True
    assert response.json()["status"] == "pending" and PHRASE not in response.text
    key_id = response.json()["key_id"]
    download = f"{path}/{key_id}/download"
    assert client.post(download, json=dict(password=PASSWORD)).status_code == 409
    assert client.post(path, json=ISSUE).status_code == 409
    with factory() as db:
        credential = db.get(PortalCredential, key_id)
        job = credential.job_id
        public = credential.key.public_key
        assert credential.sealed and b"OPENSSH" not in credential.sealed
        assert PHRASE not in str(db.get(Job, job).payload)
    monkeypatch.setattr("sftp_access_manager.linux.filesystem.ensure_no_symlink_escape", lambda *args, **kwargs: None)
    executor = StatefulOperationalExecutor(ROOT)
    executor.users["alice"] = dict(uid="1001", gid="1001", gecos="alice", home=ROOT+"/alice", shell="/sbin/nologin")
    executor.directories[ROOT+"/alice"] = dict(owner="alice", group="sftp_upload", mode=0o750)
    apply(factory, admin, job, executor)
    assert client.get(ME).json()["targets"][0]["status"] == "ready"
    settings.portal_host = "changed.example.test"
    assert client.post(download, json=dict(password=PASSWORD)).status_code == 409
    settings.portal_host = "sftp.example.test"
    wrapping = settings.portal_wrapping_key
    from pydantic import SecretStr
    settings.portal_wrapping_key = SecretStr(b64encode(secrets.token_bytes(32)).decode())
    assert client.post(download, json=dict(password=PASSWORD)).status_code == 503
    settings.portal_wrapping_key = wrapping
    assert client.post(download, json=dict(password="wrong")).status_code == 401
    assert client.get(ME).status_code == 401
    login(client, "person", PASSWORD, "portal")
    assert client.post(download, json={"confirmation": response.json()["confirmation"]}).status_code == 409
    response = client.post(download, json=dict(password=PASSWORD))
    assert response.status_code == 200, response.text
    assert "no-store" in response.headers["cache-control"]
    private = serialization.load_ssh_private_key(response.content, password=None)
    assert private.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) == public.encode()
    assert public in executor.authorized_keys[ROOT+"/alice/.ssh/authorized_keys"]
    assert client.post(download, json=dict(password=PASSWORD)).status_code == 409
    with factory() as db:
        assert db.get(PortalCredential, key_id).sealed is None
        assert all(PHRASE not in str(a.details) for a in db.scalars(select(AuditEvent)))
    rotated = client.post(path, json=ISSUE | {"previous": key_id})
    assert rotated.status_code == 201, rotated.text
    with factory() as db:
        old = db.get(PortalCredential, key_id)
        assert not old.key.enabled and old.removal_job_id
        removal = old.removal_job_id
    with factory() as db:
        bind_worker(db, ROOT)
        action = db.scalars(select(JobAction).where(JobAction.job_id == removal)).one()
        assert action.approved and action.approved_by == "portal-removal-policy"
        assert db.get(Job, removal).payload["personal_removal"] == "rotation"
        WorkerApplyService(db, executor=executor, managed_roots=(ROOT,),
                           real_execution_enabled=True).apply_approved_job_actions(removal, actor="worker")
        assert action.apply_status == "applied"
    assert client.get(ME).json()["targets"][0]["removal_status"] == "applied"
    assert public not in executor.authorized_keys[ROOT+"/alice/.ssh/authorized_keys"]
    new_id = rotated.json()["key_id"]
    revoke = f"{path}/{new_id}/revoke"
    assert client.post(revoke, json={"confirm":"wrong"}).status_code == 409
    assert client.post(revoke, json={"confirm":"alice"}).json()["status"] == "revoked"
    assert client.get(ME).json()["activity"][0]["event"] == "portal_revoked"


def test_ownership_expiry_and_deprovisioning(factory: sessionmaker[Session]) -> None:
    admin, client, path, settings, person = setup(factory)
    admin.post(PEOPLE, json=dict(username="other", password=TEMP))
    other = portal(factory, settings, "other")
    assert other.get(ME).json()["targets"] == []
    assert other.post(path, json=ISSUE).status_code == 404
    secret = settings.portal_wrapping_key
    settings.portal_wrapping_key = None
    assert client.post(path, json=ISSUE).status_code == 503
    settings.portal_wrapping_key = secret
    key_id = client.post(path, json=ISSUE).json()["key_id"]
    assert other.post(f"{path}/{key_id}/download", json=dict(password=PASSWORD)).status_code == 404
    assert other.get(ME).json()["activity"] == []
    with factory.begin() as db:
        bind_worker(db, ROOT)
        item = db.get(PortalCredential, key_id)
        item.expires_at = now() - timedelta(seconds=1)
        db.flush()
        assert not item.key.authorized
        assert expire_credentials(db) == 1
        assert expire_credentials(db) == 0
        assert not item.sealed and item.removal_job_id
    assert client.post(path, json=ISSUE).status_code == 409
    with factory.begin() as db:
        item = db.get(PortalCredential, key_id)
        for action in db.scalars(select(JobAction).where(JobAction.job_id.in_([item.job_id, item.removal_job_id]))):
            action.apply_status, action.applied_at = "applied", now()
    second = client.post(path, json=ISSUE).json()["key_id"]
    response = admin.post(f"{PEOPLE}/{person}/lifecycle/disable", json={"confirm":"person"})
    assert response.status_code == 200, response.text
    assert client.get(ME).status_code == 401
    with factory() as db:
        assert db.get(PortalCredential, second).sealed is None


def test_automatic_enrollment_without_admin_approval(
    factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin, client, path, _, person = setup(factory, "automatic")
    issued = client.post(path, json=ISSUE).json()
    key_id = issued["key_id"]
    proof = {"confirmation": issued["confirmation"]}
    assert "confirmation" not in client.get(ME).text
    executor = StatefulOperationalExecutor(ROOT)
    executor.users["alice"] = dict(uid="1001", gid="1001", gecos="alice", home=ROOT+"/alice", shell="/sbin/nologin")
    executor.directories[ROOT+"/alice"] = dict(owner="alice", group="sftp_upload", mode=0o750)
    monkeypatch.setattr("sftp_access_manager.linux.filesystem.ensure_no_symlink_escape", lambda *args, **kwargs: None)
    with factory.begin() as db:
        item = db.get(PortalCredential, key_id)
        assert item and item.sealed and b"OPENSSH" not in item.sealed
        record = db.scalar(select(JobAction).where(JobAction.job_id == item.job_id))
        assert record and record.approved and record.approved_by == "portal-enrollment-policy"
        assert db.scalar(select(AuditEvent).where(AuditEvent.action == "portal_enrollment_authorized"))
        WorkerApplyService(db, executor=executor, managed_roots=(ROOT,),
                           real_execution_enabled=True).apply_approved_job_actions(item.job_id, actor="worker")
        assert record.apply_status == "applied"
    download = f"{path}/{key_id}/download"
    assert client.post(download, json={"confirmation": "0"*64}).status_code == 409
    with monkeypatch.context() as clock:
        expired = now() + timedelta(minutes=5)
        clock.setattr("sftp_access_manager.api.portal.now", lambda: expired)
        assert client.post(download, json=proof).status_code == 409
    result = client.post(download, json=proof)
    assert client.post(download, json=proof).status_code == 409
    assert result.status_code == 200 and serialization.load_ssh_private_key(result.content, password=None)
    assert client.post(download, json={"password": PASSWORD}).status_code == 409
    url = f"{PEOPLE}/{person}/enrollment-policy"
    change = dict(enrollment_policy="manual", policy_revision=1, reason="Review future rotations")
    assert admin.post(url, json=change).json() == {"pending_jobs": []}
    assert client.get(ME).json()["targets"][0]["status"] == "downloaded"
    rotated = client.post(path, json=ISSUE | {"previous": key_id})
    assert rotated.status_code == 201 and rotated.json()["awaiting_approval"]
    with factory() as db:
        old = db.get(PortalCredential, key_id)
        assert old and old.removal_job_id
        removal = db.scalars(select(JobAction).where(JobAction.job_id == old.removal_job_id)).one()
        assert removal.approved_by == "portal-removal-policy"


def test_policy_change_fences_pending_automatic_installation(factory: sessionmaker[Session]) -> None:
    from sftp_access_manager.database.models import EndUserRoot
    from sftp_access_manager.core.apply import deserialize_planned_action
    from sftp_access_manager.core.individual_key_guard import individual_key_refusal

    _, client, path, _, person = setup(factory, "automatic")
    key_id = client.post(path, json=ISSUE).json()["key_id"]
    with factory.begin() as db:
        item = db.get(PortalCredential, key_id)
        assert item
        record = db.scalar(select(JobAction).where(JobAction.job_id == item.job_id))
        assert record and record.approved
        membership = db.get(EndUserRoot, person)
        assert membership
        membership.enrollment_policy = "manual"
        db.flush()
        action = deserialize_planned_action(record.action)
        assert individual_key_refusal(db, action, item.job_id, policy_enrolled=True)
        item.sealed = b"legacy-pickup"
    assert client.get(ME).json()["targets"][0]["status"] == "host_changed"
    assert client.post(f"{path}/{key_id}/download", json={"password": PASSWORD}).status_code == 409


def test_rotation_pressure_never_blocks_revocation(factory: sessionmaker[Session]) -> None:
    from sftp_access_manager.worker.queue import eligible
    _, client, path, _, _ = setup(factory, "automatic")
    key = client.post(path, json=ISSUE).json()["key_id"]
    for _ in range(3):
        assert client.post(path, json=ISSUE | {"previous": key}).status_code == 409
    with factory.begin() as db:
        assert len(db.scalars(select(PortalCredential)).all()) == 1
        item = db.get(PortalCredential, key)
        assert item.key.enabled and not item.removal_job_id
        action = db.scalars(select(JobAction).where(JobAction.job_id == item.job_id)).one()
        action.apply_status, action.applied_at = "applied", now()
    replacement = client.post(path, json=ISSUE | {"previous": key}).json()["key_id"]
    with factory.begin() as db:
        bind_worker(db, ROOT)
        removal = db.get(PortalCredential, key).removal_job_id
        install = db.get(PortalCredential, replacement).job_id
        earlier = db.scalars(select(JobAction).where(JobAction.job_id == install)).one()
        earlier.approved_at = now() - timedelta(minutes=2)
        db.flush()
        assert eligible(db).job_id == install  # Rotation cannot jump older eligible work.
        earlier.apply_status, earlier.applied_at = "applied", now()
    assert client.post(path, json=ISSUE | {"previous": replacement}).status_code == 409
    with factory.begin() as db:
        for item in db.scalars(select(PortalCredential)):
            item.issued_at -= timedelta(minutes=2)
    assert client.post(path, json=ISSUE | {"previous": replacement}).status_code == 409
    assert client.post(f"{path}/{replacement}/revoke", json={"confirm": "alice"}).is_success
    assert client.post(path, json=ISSUE).status_code == 409
    with factory.begin() as db:
        bind_worker(db, ROOT)
        assert eligible(db).job_id == db.get(PortalCredential, replacement).removal_job_id != removal
        for action in db.scalars(select(JobAction).where(JobAction.apply_status == "approved")):
            action.apply_status, action.applied_at = "applied", now()
    assert client.post(path, json=ISSUE).status_code == 201


def test_self_removal_priority_and_worker_guard(factory: sessionmaker[Session]) -> None:
    from sftp_access_manager.worker.queue import eligible
    _, client, path, _, _ = setup(factory, "automatic")
    issued = client.post(path, json=ISSUE).json()
    response = client.post(path + "/" + issued["key_id"] + "/revoke", json={"confirm": "alice"})
    assert response.json()["removal_status"] == "pending"
    with factory.begin() as db:
        bind_worker(db, ROOT)
        action = eligible(db)
        assert action and action.approved_by == "portal-removal-policy"
        assert action.canonical_action_kind == "remove_authorized_key"
        job = db.get(Job, action.job_id)
        assert job.payload["personal_removal"] == "revocation"
        assert db.scalar(select(AuditEvent).where(AuditEvent.action == "portal_removal_authorized"))
        credential = db.get(PortalCredential, issued["key_id"])
        credential.revoked_at = now() - timedelta(seconds=31)
        job.payload = {**job.payload, "owner_id": "wrong"}
    assert client.get(ME).json()["targets"][0]["removal_status"] == "delayed"
    with factory() as db:
        bind_worker(db, ROOT)
        WorkerApplyService(db, executor=StatefulOperationalExecutor(ROOT), managed_roots=(ROOT,),
                           real_execution_enabled=True).apply_approved_job_actions(job.id, actor="worker")
        assert db.get(JobAction, action.id).apply_status == "refused"
    assert client.get(ME).json()["targets"][0]["removal_status"] == "failed"


def test_pending_policy_change(factory: sessionmaker[Session]) -> None:
    admin, client, path, _, person = setup(factory, "automatic")
    key = client.post(path, json=ISSUE).json()["key_id"]
    url = f"{PEOPLE}/{person}/enrollment-policy"
    change = dict(enrollment_policy="manual", policy_revision=1, reason="Review personal keys")
    assert client.post(url, json=change).status_code == 403
    result = admin.post(url, json=change)
    with factory() as db:
        item = db.get(PortalCredential, key)
        assert item and result.json() == {"pending_jobs": [item.job_id]}
        event = db.scalar(select(AuditEvent).where(AuditEvent.action == "enrollment_policy_changed"))
        assert event and event.target_id == person and event.details["reason"] == change["reason"]
        job_id = item.job_id
    assert admin.post(url, json={**change, "policy_revision": 2, "enrollment_policy": "automatic"}).json() == {"pending_jobs": []}
    with factory() as db:
        action = db.scalars(select(JobAction).where(JobAction.job_id == job_id)).one()
        assert not action.approved and not action.approved_by and action.apply_status == "pending"
        review = f"/jobs/{job_id}/actions/{action.id}/approve"
    assert admin.post(review, json={"reason": "Approve after review", "actor": "operator"}).status_code == 200


def test_verified_dedicated_handoff(factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime, timedelta
    from sftp_access_manager.core.health import Check, record
    from sftp_access_manager.database.models import Entitlement, HealthSnapshot, User

    admin, client, path, _, person = setup(factory, "automatic")
    grant_id = path.split("/")[-2]
    with factory() as db:
        target_id = db.get(Entitlement, grant_id).target_id
    successor = admin.post(PEOPLE, json=dict(username="successor", password=TEMP)).json()["id"]
    url = f"{PEOPLE}/{successor}/entitlements"
    payload = {"target_id": target_id}
    link = f"{PEOPLE}/{person}/entitlements/{grant_id}/"
    key = client.post(path, json=ISSUE).json()["key_id"]
    monkeypatch.setattr("sftp_access_manager.linux.filesystem.ensure_no_symlink_escape", lambda *args, **kwargs: None)
    executor = StatefulOperationalExecutor(ROOT)
    executor.users["alice"] = dict(uid="1001", gid="1001", gecos="alice", home=ROOT+"/alice", shell="/sbin/nologin")
    executor.directories[ROOT+"/alice"] = dict(owner="alice", group="sftp_upload", mode=0o750)
    with factory() as db:
        install = db.get(PortalCredential, key).job_id
    apply_reviewed(factory, install, executor)
    assert client.post(f"{path}/{key}/revoke", json={"confirm": "alice"}).is_success
    assert admin.post(link + "disable", json={"confirm": "alice"}).is_success
    assert admin.post(url, json=payload).status_code == 409
    assert admin.post(link + "delete", json={"confirm": "alice"}).is_success
    assert admin.post(url, json=payload).status_code == 409
    with factory() as db:
        job = db.get(PortalCredential, key).removal_job_id
    apply_reviewed(factory, job, executor)
    from sftp_access_manager.worker.queue import summarize
    with factory.begin() as db:
        summarize(db, db.get(Job, job))
    assert admin.post(url, json=payload).status_code == 409
    for observed, age, status in [(("unknown",), 0, 409), ((), 20, 409), ((), 0, 201)]:
        with factory.begin() as db:
            target = db.get(User, target_id)
            check = Check("account", target.id, target.username, "", "Authorized keys",
                          "authorized_keys", (), target.updated_at.isoformat())
            at = datetime.now(UTC) - timedelta(minutes=age)
            evidence = record(check, None, observed, at)
            db.merge(HealthSnapshot(root_id=target.root_id, evidence={check.key: evidence.model_dump(mode="json")}))
        result = admin.post(url, json=payload)
        assert result.status_code == status, result.text
    assert client.post(path, json=ISSUE).status_code == 404
