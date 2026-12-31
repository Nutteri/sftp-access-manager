"""Exercise import through normal portal, policy and worker boundaries."""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.database.models import AuditEvent
from sftp_access_manager.database.models.ssh_key import PortalCredential
from tests.integration.test_portal import ISSUE, ME, ROOT, apply, apply_reviewed, setup
from tests.integration.test_operational_workflow import StatefulOperationalExecutor
from tests.unit.test_admin_management_api import factory
from tests.unit.test_people import PEOPLE
from fastapi.testclient import TestClient
from validation.enrollment_signature import signed


def public(private: Ed25519PrivateKey | None = None) -> str:
    return (private or Ed25519PrivateKey.generate()).public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def prove(client: TestClient, path: str, private: Ed25519PrivateKey) -> dict[str, str]:
    key = public(private)
    preview = client.post(path+"/validate", json={"public_key": key})
    assert preview.status_code == 200
    return dict(public_key=key, **signed(private, preview.json()["challenge"]))


@pytest.mark.parametrize("policy", ["automatic", "manual"])
def test_import(factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch, policy: str) -> None:
    admin, client, path, settings, person = setup(factory, policy)
    admin.app.state.settings = settings
    private = Ed25519PrivateKey.generate()
    key = public(private)
    payload = {"public_key": key + " stripped-comment"}
    assert client.post(path+"/import", json=ISSUE | payload).status_code == 409
    update = dict(enrollment_policy=policy, provisioning_policy="import", policy_revision=1, reason="External custody")
    endpoint = f"{PEOPLE}/{person}/enrollment-policy"
    assert admin.post(endpoint, json=update).status_code == 200
    assert admin.post(endpoint, json=update).status_code == 409
    assert client.post(path, json=ISSUE).status_code == 409
    assert admin.post(path+"/validate", json=payload).status_code == 403
    assert client.post(path+"/validate", json=payload, headers={"X-CSRF-Token":"wrong"}).status_code == 403
    assert client.post(path+"/import", json=payload).status_code == 422
    for rejected in ("-----BEGIN OPENSSH PRIVATE KEY-----", "private-text" * 4097):
        invalid = client.post(path+"/import", json=ISSUE | dict(public_key=rejected))
        assert invalid.status_code in {409, 422} and rejected[:10] not in invalid.text
    settings.portal_wrapping_key = None
    preview = client.post(path+"/validate", json=payload)
    assert preview.status_code == 200, preview.text
    proof = signed(private, preview.json()["challenge"])
    assert client.post(path+"/import", json=ISSUE | payload).status_code == 409
    assert client.post(path+"/import", json=ISSUE | payload | signed(
        Ed25519PrivateKey.generate(), proof["challenge"])).status_code == 409
    result = client.post(path+"/import", json=ISSUE | payload | proof)
    assert result.status_code == 201, result.text
    item = result.json()
    assert item["origin"] == "imported" and "confirmation" not in item
    assert item["fingerprint"] == preview.json()["fingerprint"]
    assert item["awaiting_approval"] == (policy == "manual")
    identifier = item["key_id"]
    with factory() as db:
        row = db.get(PortalCredential, identifier)
        assert row and not row.sealed and not row.downloaded_at and row.key.public_key == key
        job = row.job_id
        audit = db.scalars(select(AuditEvent).where(AuditEvent.action=="portal_imported")).one()
        assert audit.details["origin"] == "imported" and key not in str(audit.details)
    monkeypatch.setattr("sftp_access_manager.linux.filesystem.ensure_no_symlink_escape", lambda *args, **kwargs: None)
    executor = StatefulOperationalExecutor(ROOT)
    executor.users["alice"] = dict(uid="1001", gid="1001", gecos="alice", home=ROOT+"/alice", shell="/sbin/nologin")
    executor.directories[ROOT+"/alice"] = dict(owner="alice", group="sftp_upload", mode=0o750)
    from sftp_access_manager.core.drift import authorized_keys_drift_items, authorized_keys_sync_action
    from sftp_access_manager.core.individual_key_guard import individual_key_refusal
    from sftp_access_manager.identity.boundary import bind_worker
    from sftp_access_manager.linux.inventory import AuthorizedKeyEntry, AuthorizedKeysInventory

    def check_repair(installed: bool) -> None:
        with factory() as db:
            bind_worker(db, ROOT)
            credential = db.get(PortalCredential, identifier)
            assert credential is not None
            record = credential.key
            action = authorized_keys_sync_action(record.user, [record])
            assert bool(individual_key_refusal(db, action)) == (not installed)
            missing = AuthorizedKeysInventory("alice", "/fixture", False, False, (), ())
            present = AuthorizedKeysInventory("alice", "/fixture", True, True,
                                              (AuthorizedKeyEntry(1, "ssh-ed25519", key),), ())
            assert authorized_keys_drift_items(record.user, [record], missing)
            assert not authorized_keys_drift_items(record.user, [record], present)

    check_repair(False)
    if policy == "manual":
        apply(factory, admin, job, executor)
    else:
        apply_reviewed(factory, job, executor)
    check_repair(True)
    assert client.get(ME).json()["targets"][0]["status"] == "imported"
    assert admin.get("/access-overview").json()["people"][0]["accounts"][0]["credential"]["status"] == "imported"
    assert client.post(f"{path}/{identifier}/download", json=ISSUE).status_code == 409
    assert client.post(path+"/import", json=ISSUE | payload | proof | dict(previous=identifier)).status_code == 409
    duplicate = client.post(path+"/import", json=ISSUE | prove(client, path, private)
                            | dict(previous=identifier, public_key=key+" other"))
    assert duplicate.status_code == 409 and key not in duplicate.text and person not in duplicate.text
    assert client.get(ME).json()["targets"][0]["status"] == "imported"
    assert client.post(f"{path}/{identifier}/revoke", json={"confirm":"alice"}).status_code == 200
    assert client.post(path+"/validate", json=payload).status_code == 200
    with factory() as db:
        removal = db.get(PortalCredential, identifier).removal_job_id
        issued = db.scalars(select(AuditEvent).where(AuditEvent.action == "portal_imported")).one()
        revoked = db.scalars(select(AuditEvent).where(AuditEvent.action == "portal_revoked")).one()
        from sftp_access_manager.runtime.release_evidence import matches_key
        from sftp_access_manager.database.models import JobAction
        key_row = db.get(PortalCredential, identifier).key
        for job_id in (job, removal):
            action = db.scalars(select(JobAction).where(JobAction.job_id == job_id)).one()
            assert matches_key(action, key_row, key_row.user, install=job_id == job)
        assert issued.details["job_id"] == job and issued.details["revoked"] is False
        assert revoked.details["installation_job_id"] == job and revoked.details["job_id"] == removal
        assert revoked.details["revoked"] is True and not revoked.details["downloaded"]
    apply_reviewed(factory, removal, executor)
    assert client.get(ME).json()["targets"][0]["removal_status"] == "applied"


def test_choice_rotation(factory: sessionmaker[Session]) -> None:
    admin, client, path, _, person = setup(factory, "automatic")
    assert admin.post(f"{PEOPLE}/{person}/enrollment-policy", json=dict(
        enrollment_policy="automatic", provisioning_policy="choice", policy_revision=1, reason="Allow both")).is_success
    key_id = client.post(path, json=ISSUE).json()["key_id"]
    with factory() as db:
        value = db.get(PortalCredential, key_id).key.public_key
    assert client.post(path+"/validate", json={"public_key":value}).status_code == 200
    proof = prove(client, path, Ed25519PrivateKey.generate())
    assert client.post(path+"/import", json=ISSUE | proof | dict(previous=key_id)).status_code == 409
    with factory.begin() as db:
        from sftp_access_manager.identity.auth import now
        from sftp_access_manager.database.models import JobAction
        action = db.scalars(select(JobAction).where(
            JobAction.job_id == db.get(PortalCredential, key_id).job_id)).one()
        action.apply_status, action.applied_at = "applied", now()
    rotated = client.post(path+"/import", json=ISSUE | proof | dict(previous=key_id))
    assert rotated.status_code == 201, rotated.text
    assert client.post(path, json=ISSUE | dict(previous=rotated.json()["key_id"])).status_code == 409
    assert client.post(path+"/validate", json={"public_key":value}).status_code == 200


def test_duplicate_in_other_root(factory: sessionmaker[Session]) -> None:
    from tests.unit.test_admin_management_api import TEMP
    from tests.unit.test_people import setup_admin
    from tests.integration.test_portal import portal
    from sftp_access_manager.config.settings import Settings

    _, admin, _, roots = setup_admin(factory)
    private = Ed25519PrivateKey.generate()
    key = public(private)
    for i, root in enumerate(roots):
        admin.headers["X-SFTP-Root"] = root
        name = f"person{i}"
        person = admin.post(PEOPLE, json=dict(username=name, password=TEMP, provisioning_policy="import")).json()
        assert person["provisioning_policy"] == "import"
        target = admin.post("/users", json=dict(username=f"target{i}")).json()["id"]
        grant = admin.post(f"{PEOPLE}/{person['id']}/entitlements", json=dict(target_id=target)).json()["id"]
        client = portal(factory, Settings(portal_host="sftp.example.test"), name)
        path = f"/api/portal/targets/{grant}/keys"
        response = client.post(path+"/import", json=ISSUE | prove(client, path, private)
                               | dict(public_key=key + f" workstation{i}"))
        assert response.status_code == (409 if i else 201), response.text
        if i:
            assert "person0" not in response.text and "target0" not in response.text



@pytest.mark.parametrize("method", ["generate", "import"])
@pytest.mark.parametrize("policy", ["manual", "automatic"])
def test_method_change_closes_pending_enrollment(factory: sessionmaker[Session], method: str, policy: str) -> None:
    from sftp_access_manager.database.models import JobAction

    admin, client, path, _, person = setup(factory, policy)
    endpoint = f"{PEOPLE}/{person}/enrollment-policy"
    change = dict(enrollment_policy=policy, reason="Review credential custody")
    if method == "import":
        assert admin.post(endpoint, json=dict(change, provisioning_policy="import", policy_revision=1)).is_success
    response = (client.post(path, json=ISSUE) if method == "generate" else
                client.post(path + "/import", json=ISSUE | prove(client, path, Ed25519PrivateKey.generate())))
    key = response.json()["key_id"]
    result = admin.post(endpoint, json=dict(change, provisioning_policy="import" if method == "generate" else "generate",
                                             policy_revision=1 if method == "generate" else 2))
    assert result.status_code == 200, result.text
    with factory() as db:
        item = db.get(PortalCredential, key)
        assert item and item.revoked_at and not item.key.enabled and not item.sealed and item.removal_job_id
        assert result.json()["pending_jobs"] == [item.removal_job_id]
        action = db.scalars(select(JobAction).where(JobAction.job_id == item.job_id)).one()
        assert action.lifecycle_closed and not action.approved and action.apply_status == "cancelled"
        route = f"/jobs/{item.job_id}/actions/{action.id}/approve"
    assert admin.post(route, json={"reason": "Old enrollment review"}).status_code == 409
    assert client.post(f"{path}/{key}/download", json=ISSUE).status_code == 409


@pytest.mark.parametrize("downloaded", [True, False])
def test_method_change_preserves_delivered_only(factory: sessionmaker[Session], downloaded: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    admin, client, path, _, person = setup(factory, "automatic")
    key = client.post(path, json=ISSUE).json()["key_id"]
    with factory() as db:
        item = db.get(PortalCredential, key)
        assert item
        job = item.job_id
    monkeypatch.setattr("sftp_access_manager.linux.filesystem.ensure_no_symlink_escape", lambda *args, **kwargs: None)
    executor = StatefulOperationalExecutor(ROOT)
    executor.users["alice"] = dict(uid="1001", gid="1001", gecos="alice", home=ROOT+"/alice", shell="/sbin/nologin")
    executor.directories[ROOT+"/alice"] = dict(owner="alice", group="sftp_upload", mode=0o750)
    apply_reviewed(factory, job, executor)
    download = f"{path}/{key}/download"
    if downloaded:
        assert client.post(download, json=ISSUE).is_success
    assert admin.post(f"{PEOPLE}/{person}/enrollment-policy", json=dict(enrollment_policy="automatic",
        provisioning_policy="import", policy_revision=1, reason="Require client keys")).is_success
    assert client.post(download, json=ISSUE).status_code == 409
    with factory() as db:
        item = db.get(PortalCredential, key)
        assert item and not item.sealed and item.key.enabled == downloaded


@pytest.mark.parametrize("policy", ["automatic", "manual"])
def test_independent_guards_on_legacy_pending_policy(factory: sessionmaker[Session], policy: str) -> None:
    """A retained pre-upgrade job must fail even when no cancellation was recorded."""
    from sftp_access_manager.database.models import EndUserRoot, JobAction
    from sftp_access_manager.identity.boundary import bind_worker
    from sftp_access_manager.worker.apply import WorkerApplyService

    admin, client, path, _, person = setup(factory, policy)
    key = client.post(path, json=ISSUE).json()["key_id"]
    with factory.begin() as db:
        membership = db.get(EndUserRoot, person)
        assert membership
        membership.provisioning_policy = "import"
        item = db.get(PortalCredential, key)
        assert item
        job = item.job_id
        identifier = db.scalars(select(JobAction.id).where(JobAction.job_id == job)).one()
    if policy == "manual":
        response = admin.post(f"/jobs/{job}/actions/{identifier}/approve", json={"reason": "Legacy decision"})
        assert response.status_code == 409 and "method" in response.text
    else:
        executor = StatefulOperationalExecutor(ROOT)
        with factory() as db:
            bind_worker(db, ROOT)
            WorkerApplyService(db, executor=executor, managed_roots=(ROOT,),
                               real_execution_enabled=True).apply_approved_job_actions(job, actor="worker")
            action = db.get(JobAction, identifier)
            assert action and action.apply_status == "refused" and not executor.mutation_commands


def test_import_expires_and_cannot_be_reused(factory: sessionmaker[Session]) -> None:
    from datetime import timedelta
    from sftp_access_manager.identity.auth import now
    from sftp_access_manager.identity.boundary import bind_worker
    from sftp_access_manager.identity.credentials import expire_credentials

    admin, client, path, _, person = setup(factory, "automatic")
    assert admin.post(f"{PEOPLE}/{person}/enrollment-policy", json=dict(
        enrollment_policy="automatic", provisioning_policy="import", policy_revision=1, reason="External")).is_success
    payload = ISSUE | prove(client, path, Ed25519PrivateKey.generate())
    current = client.post(path+"/import", json=payload).json()["key_id"]
    with factory.begin() as db:
        bind_worker(db, ROOT)
        item = db.get(PortalCredential, current)
        assert item is not None
        item.expires_at = now() - timedelta(seconds=1)
        db.flush()
        assert expire_credentials(db) == 1
        assert item.removal_job_id and not item.key.enabled and not item.sealed
        assert expire_credentials(db) == 0
    assert client.post(path+"/import", json=payload).status_code == 409
