from sftp_access_manager.database.models import AuditEvent
from tests.rbac.test_m71 import Factory
from tests.unit.test_admin_management_api import factory
from tests.unit.test_people import setup_admin


def test_administration_evidence(factory: Factory) -> None:
    _, client, _, roots = setup_admin(factory)
    assert client.get("/policies").json()["enrollment"] == "automatic"
    assert client.get("/system-health").json()["worker"] is None
    with factory.begin() as db:
        db.add(AuditEvent(root_id=roots[0], actor="scheduler", action="scheduled_drift",
                          target_type="managed_root", target_id=roots[0], result="failed"))
    result = client.get("/system-health").json()
    assert result["scheduler"]["drift"]["result"] == "failed"
    assert result["scheduler"]["findings"] is None
    client.headers["X-SFTP-Root"] = roots[1]
    assert client.get("/system-health").json()["scheduler"]["drift"] is None
    assert client.get("/policies").json()["root"] != result["root"]
