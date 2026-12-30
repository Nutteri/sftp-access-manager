from datetime import UTC, datetime, timedelta

from sftp_access_manager.core.certificate_inventory import CertificateInventory
from sftp_access_manager.api.control_center import Work, operations
from tests.rbac.test_m71 import Factory
from tests.rbac.test_m75 import prepare, request_job
from tests.unit.test_admin_management_api import factory


def test_attention(factory: Factory) -> None:
    client, _, path, _ = prepare(factory)
    job = request_job(client, path)
    calls = []

    def unavailable() -> datetime:
        calls.append(True)
        raise OSError("private configuration")

    client.app.state.certificates = CertificateInventory(unavailable, lambda: datetime.now(UTC) - timedelta(days=1))
    url = "/findings?overview=true&limit=1"
    result = client.get(url)
    assert "private configuration" not in result.text
    data = result.json()
    op = data["overview"]["operations"]
    assert op["signals"][0]["service"] == "Database TLS"
    assert op["signals"][0]["severity"] == "critical"
    assert len(op["signals"]) == data["active"] + 2
    repair, = [s for s in op["signals"] if s["job"] == job]
    assert repair["finding"] == path.split("/")[-1] and repair["review_since"]
    assert op["coverage"]["failed"] == 2
    client.headers["X-SFTP-Root"] = client.get("/auth/session").json()["roots"][1]["id"]
    other = client.get(url).json()["overview"]["operations"]
    assert len(other["signals"]) == 2 and not other["coverage"]
    assert calls == [True]


def test_thresholds(factory: Factory) -> None:
    at = datetime.now(UTC)
    inventory = CertificateInventory(lambda: at + timedelta(days=14), lambda: at + timedelta(days=15))
    work = Work(id="job", label="Change", state="Review required", created_at=at - timedelta(days=1),
                mine=True, finding_id=None)
    with factory() as db:
        db.info["root_id"] = "test"
        cert, approval = operations(db, [], [], [work], inventory, at, set()).signals
        assert cert.service == "Management HTTPS" and cert.severity == "high"
        assert approval.observed == "Review overdue" and approval.deadline == at
        assert not operations(db, [], [], [], inventory, at - timedelta(seconds=1), set()).signals


def test_key_window_and_revocation(factory: Factory) -> None:
    from sftp_access_manager.database.models import InboundAuthorizedKey, Job
    from sftp_access_manager.database.models.ssh_key import PortalCredential
    from sftp_access_manager.identity.auth import now
    from tests.unit.test_admin_management_api import TEMP
    from tests.unit.test_people import PEOPLE, setup_admin

    _, client, _, roots = setup_admin(factory)
    account = client.post("/users", json=dict(username="target")).json()["id"]
    person = client.post(PEOPLE, json=dict(username="employee", password=TEMP)).json()["id"]
    grant = client.post(f"{PEOPLE}/{person}/entitlements", json=dict(target_id=account)).json()["id"]
    with factory.begin() as db:
        job = Job(root_id=roots[0], kind="test", status="succeeded")
        key = InboundAuthorizedKey(user_id=account, entitlement_id=grant,
                                   public_key="ssh-ed25519 AAAA", fingerprint="test")
        db.add_all([job, key])
        db.flush()
        key_id = key.id
        db.add(PortalCredential(root_id=roots[0], key_id=key_id, job_id=job.id, host="test", port=22,
                                issued_at=now(), expires_at=now() + timedelta(days=7)))

    def warnings() -> list[str]:
        op = client.get("/findings?overview=true").json()["overview"]["operations"]
        return [s["person"] for s in op["signals"] if s["person"]]

    assert warnings() == [person]
    client.headers["X-SFTP-Root"] = roots[1]
    assert not warnings()
    client.headers["X-SFTP-Root"] = roots[0]
    with factory.begin() as db:
        credential = db.get(PortalCredential, key_id)
        assert credential
        credential.revoked_at = now()
    assert not warnings()
