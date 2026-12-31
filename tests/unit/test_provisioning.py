"""Access request submission through the real authorization and transaction boundaries."""
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.onboarding_guard import check_onboarding
from sftp_access_manager.database.models import (
    AccessRequest, AuditEvent, Entitlement, Folder, Job, JobAction, PermissionGrant, Role, User,
)
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.linux.inventory import LinuxGroupInventory, LinuxUserInventory, PosixAclEntry
from tests.unit.test_access_requests import ALICE, BASE, draft
from tests.unit.test_admin_management_api import TEMP, factory
from tests.unit.test_people import PEOPLE, setup_admin


@pytest.fixture()
def inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ReadOnlyManagementService, "get_inventory_users",
                        lambda self: (LinuxUserInventory("owner", 1001, 1001, "", "/", "/bin/false"),))
    monkeypatch.setattr(ReadOnlyManagementService, "get_inventory_groups",
                        lambda self: (LinuxGroupInventory("team", 1001, ()),))
    monkeypatch.setattr(ReadOnlyManagementService, "directory_present", lambda self, path: path.endswith("/data"))
    monkeypatch.setattr(ReadOnlyManagementService, "require_provisioning_parent", lambda self, path: None)


def review(client: TestClient, intent: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    assert client.put(BASE + "/defaults", json={"version": 0, "defaults": {
        "owner": "owner", "group": "team"}}).is_success
    path = draft(client, intent)
    result = client.post(path + "/preview", json={"version": 1})
    assert result.is_success, result.text
    return path, {"version": 1, "digest": result.json()["digest"], "password": TEMP}



def test_unsafe_parent_rejected_before_submission(factory: sessionmaker[Session], inventory: None,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    _, client, _, _ = setup_admin(factory)
    assert client.put(BASE + "/defaults", json={"version": 0, "defaults": {"parent": "/"}}).status_code == 409
    path, body = review(client, ALICE)

    def refuse(service: ReadOnlyManagementService, parent: str) -> None:
        assert parent == "/sftp/a/data"
        raise ValueError("Invalid parent")

    monkeypatch.setattr(ReadOnlyManagementService, "require_provisioning_parent", refuse)
    assert client.post(path + "/submit", json=body).status_code == 409
    with factory() as db:
        assert not db.scalar(select(Job)) and not db.scalar(select(User))
        assert db.scalars(select(AccessRequest)).one().status == "draft"


@pytest.mark.parametrize("fault", ["jail", "owner", "group", "write", "shared", "other", "link", "mask",
                                   "traverse", "default", "label", "api", "scheduler", "masked", "valid"])
def test_provisioning_parent(fault: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from sftp_access_manager.core.provisioning_parent import require_parent
    from sftp_access_manager.linux.inventory import FilesystemMetadata, LinuxInventoryService

    root = "/sftp/a"
    name = root if fault == "jail" else root + "/data"
    meta = FilesystemMetadata(name, "symbolic link" if fault == "link" else "directory",
                              "root" if fault == "owner" else "sftpm-worker",
                              "other" if fault == "group" else HostRoot(root).group,
                              {"write": 0o510, "shared": 0o730, "other": 0o711, "mask": 0o700}.get(fault, 0o710), 0)
    service = LinuxInventoryService(managed_host=True)
    monkeypatch.setattr(service, "filesystem", lambda path: meta)
    monkeypatch.setattr(service, "acls", lambda path, compare_masks: (
        PosixAclEntry(path, "group", None, "---" if fault == "traverse" else "--x", fault == "default"),
        PosixAclEntry(path, "mask", None, "---" if fault == "masked" else "--x", False),
        *(PosixAclEntry(path, "user", "sftpm-" + who, "--x", False)
          for who in ("api", "scheduler") if who != fault)))
    monkeypatch.setattr("sftp_access_manager.core.provisioning_parent.actual_label",
                        lambda path: "system_u:object_r:" + ("var_t" if fault == "label" else "user_home_t") + ":s0")
    if fault == "valid":
        require_parent(service, root, name)
    else:
        with pytest.raises(ValueError):
            require_parent(service, root, name)


def test_ordered_submission_and_portal_gate(factory: sessionmaker[Session], inventory: None) -> None:
    _, client, _, roots = setup_admin(factory)
    path, body = review(client, dict(ALICE, provisioning_policy="import", entitlement_expires_at="2099-01-02T00:00:00Z", justification="Reporting",
                                    access=[*ALICE["access"], {"new_path": "/data/reports", "permission": "read",
                                                               "expires_at": "2099-01-01T00:00:00Z"}]))
    client.headers["X-SFTP-Root"] = roots[1]
    assert client.post(path + "/submit", json=body).status_code == 404
    client.headers["X-SFTP-Root"] = roots[0]
    response = client.post(path + "/submit", json=body)
    assert response.status_code == 202, response.text
    assert TEMP not in response.text
    assert client.get(PEOPLE).json()[0]["provisioning_policy"] == "import"
    assert client.post(path + "/submit", json=body).json() == response.json()
    assert client.post(path + "/cancel", json={"version": 2}).status_code == 409
    assert client.post(path + "/submit", json=dict(body, digest="0"*64)).status_code == 409
    with factory() as db:
        job = db.scalars(select(Job)).one()
        assert job.id == response.json()["provisioning_job_id"]
        assert job.payload["access_request_id"] == path.split("/")[-1]
        assert TEMP not in str(job.payload)
        actions = list(db.scalars(select(JobAction).order_by(JobAction.action_index)))
        assert [a.canonical_action_kind for a in actions] == [
            "create_user", "create_group", "create_group", "create_directory", "create_directory",
            "set_acl", "set_default_acl", "set_acl", "set_default_acl", "add_group_membership", "add_group_membership"]
        assert all(a.approval_required and not a.approved for a in actions)
        assert all(TEMP not in str(a.action) for a in actions)
        assert db.scalars(select(PermissionGrant).where(PermissionGrant.expires_at.is_not(None))).one().schedule_reason == "Reporting"
        assert len(db.scalars(select(User)).one().roles) == 2
        event = db.scalars(select(AuditEvent).where(AuditEvent.action == "access_request_submitted")).one()
        assert event.details["job_id"] == job.id and TEMP not in str(event.details)
        grant = db.scalars(select(Entitlement)).one()
        assert all(a.managed_root == "/sftp/a" for a in actions)
        check_onboarding(db, job, actions[0])
        for status in ("pending", "failed", "cancelled", "rejected", "retired", "succeeded"):
            job.status = status
            assert grant.effective == (status == "succeeded")
        grant.disabled_at = grant.expires_at
        db.flush()
        with pytest.raises(ValueError, match="dependencies changed"):
            check_onboarding(db, job, actions[-1])


def test_failed_host_check_rolls_back_every_resource(factory: sessionmaker[Session], inventory: None,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    _, client, _, _ = setup_admin(factory)
    path, body = review(client, ALICE)
    monkeypatch.setattr(ReadOnlyManagementService, "directory_present", lambda self, path: True)
    assert client.post(path + "/submit", json=body).status_code == 409
    assert client.get(PEOPLE).json() == []
    with factory() as db:
        for model in (User, Folder, Role, Job, JobAction, PermissionGrant, Entitlement):
            assert not db.scalar(select(model))
        assert db.scalars(select(AccessRequest)).one().status == "draft"


def test_revalidation_and_secret_handling(factory: sessionmaker[Session], inventory: None) -> None:
    _, client, _, _ = setup_admin(factory)
    path, body = review(client, ALICE)
    bad = client.post(path + "/submit", json=dict(body, password="shortsecret"))
    assert bad.status_code == 422 and "shortsecret" not in bad.text
    assert client.post(path + "/submit", json=dict(body, password=None)).status_code == 409
    assert client.put(BASE + "/defaults", json={"version":1,"defaults":{"owner":"owner","group":"team","mode":"0750"}}).is_success
    assert client.post(path + "/submit", json=body).status_code == 409
    assert client.get(PEOPLE).json() == []


def test_existing_account_and_exact_role_reuse(factory: sessionmaker[Session], inventory: None,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    _, client, _, _ = setup_admin(factory)
    person = client.post(PEOPLE, json={"username":"reader","password":TEMP}).json()
    target = client.post("/users", json={"username":"shared"}).json()
    role = client.post("/roles", json={"name":"shared_ro","linux_group":"sftp_shared_ro"}).json()
    folder = client.post("/folders", json={"path":"/sftp/a/data","owner":"owner","group":"team","mode":448}).json()
    assert client.post("/permission-grants", json={"role_id":role["id"], "folder_id":folder["id"],
                                                   "permission":"read"}).is_success
    with factory.begin() as db:
        db.scalars(select(Role)).one().managed_gid = 1500
    path, body = review(client, {"person_id":person["id"], "target_id":target["id"],
                                  "access":[{"folder_id":folder["id"], "permission":"read"}]})
    del body["password"]
    assert client.post(path+"/submit", json=body).status_code == 409
    monkeypatch.setattr(ReadOnlyManagementService, "get_inventory_users",
                        lambda self: (LinuxUserInventory("shared", 1010, 1001, "", "/", "/sbin/nologin"),))
    monkeypatch.setattr(ReadOnlyManagementService, "get_inventory_groups",
                        lambda self: (LinuxGroupInventory(HostRoot("/sftp/a").group, 1001, ()),
                                      LinuxGroupInventory("sftp_shared_ro", 1500, ())))
    monkeypatch.setattr(ReadOnlyManagementService, "grant_inventory", lambda self, f: tuple(
        PosixAclEntry(f.path, "group", "sftp_shared_ro", "r-x", default) for default in (False, True)))
    result = client.post(path+"/submit",json=body)
    assert result.status_code == 202, result.text
    job_id = result.json()["provisioning_job_id"]
    assert client.get("/jobs/"+job_id).is_success
    with factory() as db:
        action = db.scalars(select(JobAction)).one()
        assert action.canonical_action_kind == "add_group_membership"
        assert action.resource_scope == "/sftp/a"
        assert db.scalars(select(Role)).one().id == role["id"]
        assert db.scalars(select(Entitlement)).one().principal_id == person["id"]

    # Neither a pending nor a completed assignment may be shared.
    path = draft(client, {"new_person":"reader2", "target_id":target["id"],
                          "access":[{"folder_id":folder["id"], "permission":"read"}]})
    assert client.post(path+"/preview",json={"version":1}).status_code == 409
    with factory.begin() as db:
        db.scalars(select(Job)).one().status = "succeeded"
    assert client.post(path+"/preview",json={"version":1}).status_code == 409

    # A separate, unassigned account can inherit the same role after verification.
    other = client.post("/users", json={"username":"reader_two"}).json()
    assert client.post("/users/"+other["id"]+"/roles/"+role["id"], json={}).is_success
    monkeypatch.setattr(ReadOnlyManagementService, "get_inventory_users",
                        lambda self: (LinuxUserInventory("reader_two", 1011, 1001, "", "/", "/sbin/nologin"),))
    monkeypatch.setattr(ReadOnlyManagementService, "get_inventory_groups",
                        lambda self: (LinuxGroupInventory(HostRoot("/sftp/a").group, 1001, ()),
                                      LinuxGroupInventory("sftp_shared_ro", 1500, ("reader_two",))))
    path = draft(client, {"new_person":"reader2", "target_id":other["id"],
                                    "access":[{"folder_id":folder["id"], "permission":"read"}]})
    digest = client.post(path+"/preview",json={"version":1}).json()["digest"]
    payload = {"version":1, "digest":digest, "password":TEMP}
    for status in ("indeterminate", "unexpected_access", "compliant"):
        monkeypatch.setattr(ReadOnlyManagementService, "verify_filesystem",
                            lambda *args, status=status: SimpleNamespace(status=status))
        result = client.post(path+"/submit",json=payload)
        assert result.status_code == (202 if status == "compliant" else 409), result.text
    with factory() as db:
        completed = db.get(Job, result.json()["provisioning_job_id"])
        assert completed and completed.status == "succeeded"
        assert not db.scalar(select(JobAction).where(JobAction.job_id == completed.id))
        assert db.scalars(select(Entitlement).where(Entitlement.provisioning_job_id == completed.id)).one().effective
