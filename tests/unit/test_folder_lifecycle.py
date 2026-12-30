"""Exercise the API and prove that retirement has no Linux dispatch."""
from unittest.mock import Mock

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.execution_policy import ExecutionCapability as Cap, ExecutionPolicy, ExecutionPolicyMode
from sftp_access_manager.core.folder_lifecycle import retirement, validate_retirement
from sftp_access_manager.core.models import ActionPlan
from sftp_access_manager.database.models import Folder, JobAction, PermissionGrant, Role, User
from sftp_access_manager.database.repositories import FolderRepository
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.linux.executor import dry_run_action
from sftp_access_manager.rbac.action_scope import review_metadata_for_action
from sftp_access_manager.worker.apply import WorkerApplyService
from sftp_access_manager.worker.reconcile_job import persist_workflow_reconcile_job
from sftp_access_manager.worker.runtime_policy import COMMANDS, HOST_CAPABILITIES, WRITABLE_CAPABILITIES
from tests.unit.test_admin_management_api import TEMP, activate, browser, factory
from tests.unit.test_worker_apply import approve_action

ROOT = "/sftp/a"
PATH = ROOT + "/in_1"


def test_api_flow(factory: sessionmaker[Session]) -> None:
    owner = browser(factory)
    profile = activate(owner, "bootstrap")
    admin, other = browser(factory), browser(factory)
    for client, name, path in [(admin, "admina", ROOT), (other, "adminb", "/sftp/b")]:
        root = next(r["id"] for r in profile["roots"] if r["path"] == path)
        assert owner.post("/identity/administrators", json=dict(
            username=name, password=TEMP, root_ids=[root])).status_code == 201
        activate(client, name)
    data = {"path": PATH, "owner": "alice", "group": "billing", "mode": 0o750}
    created = admin.post("/folders", json=data)
    assert created.status_code == 201, created.text
    identifier = created.json()["id"]
    url = "/folders/" + identifier
    assert other.get(url + "/preview").status_code == 404
    assert other.patch(url, json={"description": "no", "reason": "no"}).status_code == 404

    def confirm() -> dict[str, str]:
        result = admin.get(url + "/preview")
        assert result.status_code == 200, result.text
        return {"confirm_path": PATH, "preview_token": result.json()["preview_token"], "reason": "retention"}

    original = confirm()
    assert admin.post(url + "/delete", json=original).status_code == 409
    for changes in ({"mode": 0o777}, {"path": "/sftp/a/other"}, {"owner": None}, {"owner": "bad name"}):
        assert admin.patch(url, json={**changes, "reason": "test"}).status_code == 422
    edited = admin.patch(url, json={"reason": "change", "owner": "bob", "group": "finance",
                                   "mode": 0o700, "description": "Invoices"})
    assert edited.json()["description"] == "Invoices"
    assert edited.json()["mode"] == 0o700
    for stale in (original, {**confirm(), "confirm_path": "/sftp/a/wrong"}):
        assert admin.post(url + "/lifecycle", json={**stale, "decision": "disable"}).status_code == 409
    for decision in ("disable", "restore", "disable"):
        response = admin.post(url + "/lifecycle", json={**confirm(), "decision": decision})
        assert response.status_code == 200, response.text
        assert response.json()["enabled"] == (decision == "restore")
    assert admin.post("/folders", json={**data, "path": PATH + "/child"}).status_code == 409
    assert admin.post("/users", json={"username": "bob", "sftp_root_folder_id": identifier}).status_code == 409
    role = admin.post("/roles", json={"name": "sales", "linux_group": "sftp_sales"}).json()
    assert admin.post("/permission-grants", json={
        "role_id": role["id"], "folder_id": identifier, "permission": "read"}).status_code == 409
    snapshot = confirm()
    requested = admin.post(url + "/delete", json=snapshot)
    assert requested.status_code == 202, requested.text
    assert admin.post(url + "/delete", json=snapshot).status_code == 409
    assert admin.post(url + "/lifecycle", json={**snapshot, "decision": "restore"}).status_code == 409
    job_id = requested.json()["id"]
    with factory() as db:
        item = db.scalar(select(JobAction).where(JobAction.job_id == job_id))
        assert item and not item.approved
        aid = item.id
    approval = "/jobs/" + job_id + "/actions/" + aid + "/approve"
    assert admin.post(approval, json={"reason": "retain data"}).status_code == 409
    assert owner.post("/identity/administrators", json=dict(
        username="reviewer", password=TEMP, root_ids=[profile["roots"][0]["id"]])).is_success
    reviewer = browser(factory)
    activate(reviewer, "reviewer")
    assert reviewer.post(approval, json={"reason": "retain data"}).status_code == 200
    with factory() as db:
        bind_worker(db, ROOT)
        assert apply(db, aid) == 1
    assert admin.get(url).status_code == 404
    assert admin.get("/folders").json() == []
    assert admin.post("/folders", json=data).status_code == 409


def apply(db: Session, aid: str) -> int:
    executor = Mock(enable_real_execution=True)
    worker = WorkerApplyService(db, executor=executor, managed_roots=(ROOT,), real_execution_enabled=True,
        execution_policy=ExecutionPolicy(ExecutionPolicyMode.RESTRICTED_CAPABILITIES, frozenset({Cap.FOLDER_RETIRE})))
    result = worker.apply_job_action(aid)
    executor.run.assert_not_called()
    return result.applied_count


@pytest.mark.parametrize("change", ["target", "grant", "child", "restore", "job", "similar"])
def test_worker_dependencies(factory: sessionmaker[Session], change: str) -> None:
    with factory.begin() as db:
        bind_worker(db, ROOT)
        folder = FolderRepository(db).create(path=PATH, owner="alice", group="finance", mode=0o750)
        folder.enabled = False
        job, actions = persist_workflow_reconcile_job(
            db, managed_root=ROOT, actor="admin", payload={"operation": "retire_folder", "folder_id": folder.id},
            plan=ActionPlan(actions=(retirement(folder, ROOT),), dry_run=True))
        folder.retirement_job_id = job.id
        aid = actions[0].id
        approve_action(db, aid)
        if change == "target":
            db.add(User(username="bob", sftp_root_folder=folder, enabled=False))
        if change == "grant":
            db.add(PermissionGrant(folder=folder, role=Role(name="test", linux_group="sftp_test"),
                                   permission="read", enabled=False))
        if change in {"child", "similar"}:
            db.add(Folder(path=PATH + "/child" if change == "child" else ROOT + "/inx1/child",
                          owner="alice", group="finance", mode=0o750))
        if change == "restore":
            folder.enabled = True
        if change == "job":
            folder.retirement_job_id = "other"
    with factory() as db:
        bind_worker(db, ROOT)
        assert apply(db, aid) == int(change == "similar")


def test_retirement_has_no_command_or_mount_privileges() -> None:
    assert not COMMANDS[Cap.FOLDER_RETIRE]
    assert Cap.FOLDER_RETIRE not in HOST_CAPABILITIES | WRITABLE_CAPABILITIES
    assert not ExecutionPolicy().decide(Cap.FOLDER_RETIRE).allowed
    action = retirement(Folder(id="one", path=PATH), ROOT)
    assert not dry_run_action(action).command
    review = review_metadata_for_action(action, managed_roots=(ROOT,))
    with pytest.raises(ValueError):
        validate_retirement(action, review, ("/sftp/b",))
    action.parameters["preserve_data"] = False
    with pytest.raises(ValueError):
        validate_retirement(action, review, (ROOT,))
