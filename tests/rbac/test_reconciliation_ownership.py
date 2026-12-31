"""Single and bulk reconciliation must honor the same connected ownership boundary."""
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.core.review_authority import ReviewDenied, capture, verify
from sftp_access_manager.database.models import AuditEvent, Job, JobAction, Principal, Role, User
from sftp_access_manager.database.models.ownership import Member
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.identity.ownership import OwnershipDenied
from sftp_access_manager.identity.reconciliation import DENIED
from tests.rbac.test_m71 import ACCESS_MANAGER, APPROVAL_OPERATOR, Factory, assign
from tests.rbac.test_m72 import create_team
from tests.unit.test_admin_management_api import TEMP, activate, browser, factory
from tests.unit.test_people import ADMINS, setup_admin

BULK = "/users/workflows/reconcile-job"


def account(client: TestClient, name: str, team: str | None = None) -> str:
    headers = {"X-SFTP-Team": team} if team else {}
    return str(client.post("/users", json={"username": name}, headers=headers).json()["id"])


def single(identifier: str) -> str:
    return f"/users/{identifier}/workflow/reconcile-job"


def test_atomic_selection(factory: Factory, monkeypatch: pytest.MonkeyPatch) -> None:
    _, client, actor, roots = setup_admin(factory)
    client.headers["X-SFTP-Root"] = roots[1]
    foreign = account(client, "outside")
    client.headers["X-SFTP-Root"] = roots[0]
    first = create_team(client, actor)
    second = create_team(client, actor, "Finance")
    own, other = account(client, "alpha", first), account(client, "bravo", second)
    unassigned = account(client, "unassigned")
    assign(factory, ACCESS_MANAGER)
    with factory.begin() as db:
        db.delete(db.get(Member, (roots[0], second, actor)))
    plan = Mock(return_value=ActionPlan())
    monkeypatch.setattr(ReadOnlyManagementService, "generate_reconcile_plan_for_user", plan)
    assert client.post(single(other)).status_code == 403
    for ids, status in [([own, other], 403), ([other], 403), ([other, own], 403),
                        ([unassigned], 403), ([own, foreign], 404), ([own, own], 422)]:
        response = client.post(BULK, json={"user_ids": ids, "reason": "sensitive reason"})
        assert response.status_code == status, response.text
    plan.assert_not_called()
    with factory() as db:
        assert not db.scalar(select(Job.id)) and not db.scalar(select(JobAction.id))
        assert not db.scalar(select(AuditEvent.id).where(AuditEvent.action.in_(
            ("workflow_reconcile_job_created", "workflow_bulk_reconcile_job_created", "job_created"))))
        events = list(db.scalars(select(AuditEvent).where(AuditEvent.action == DENIED)))
        assert len(events) == 2
        assert {e.details["selection_count"] for e in events} == {1, 2}
        assert all(e.result == "denied" and e.root_id == roots[0] and e.details["actor_id"] == actor
                   and other not in str(e.details) and "sensitive reason" not in str(e.details) for e in events)
    assert client.post(single(own)).status_code == 201
    assert client.post(BULK, json={"user_ids": [own]}).status_code == 201
    with factory.begin() as db:
        db.delete(db.get(Member, (roots[0], first, actor)))
    assert client.post(BULK, json={"user_ids": [own]}).status_code == 403


def test_fallback_and_membership(factory: Factory, monkeypatch: pytest.MonkeyPatch) -> None:
    _, client, actor, _ = setup_admin(factory)
    monkeypatch.setattr(ReadOnlyManagementService, "generate_reconcile_plan_for_user", Mock(return_value=ActionPlan()))
    assign(factory, ACCESS_MANAGER)
    target = account(client, "alpha")
    assert client.post(BULK, json={"user_ids": [target]}).status_code == 201
    from sftp_access_manager.rbac.bootstrap import PLATFORM_ADMIN
    assign(factory, PLATFORM_ADMIN)
    first, second = create_team(client, actor), create_team(client, actor, "Finance")
    a, b = account(client, "bravo", first), account(client, "charlie", second)
    assert client.post(BULK, json={"user_ids": [target, a, b]}).status_code == 201
    assign(factory, ACCESS_MANAGER)
    assert client.post(BULK, json={"user_ids": [a, b]}).status_code == 201
    assign(factory, APPROVAL_OPERATOR)
    assert client.post(BULK, json={"user_ids": [a, b]}).status_code == 403


def test_persistence_guard(factory: Factory) -> None:
    _, client, actor, roots = setup_admin(factory)
    target = account(client, "alpha")
    create_team(client, actor)
    assign(factory, ACCESS_MANAGER)
    for ids, names in [([target], ["alpha"]), ([target], ["wrong"]), ([], []), ([target], [])]:
        with factory() as db:
            bind_worker(db, "/sftp/a")
            capture(db, db.get(Principal, actor))
            db.add(Job(root_id=roots[0], kind="reconcile", dry_run=False, payload={
                "workflow": "bulk_user_reconcile", "managed_root": "/sftp/a", "user_ids": ids, "usernames": names}))
            with pytest.raises(OwnershipDenied):
                db.flush()


def test_connected_authority_at_review_and_dispatch(factory: Factory, monkeypatch: pytest.MonkeyPatch) -> None:
    owner, client, actor, roots = setup_admin(factory)
    first, second = create_team(client, actor), create_team(client, actor, "Finance")
    target = account(client, "alpha", first)
    role = client.post("/roles", headers={"X-SFTP-Team": first},
                       json={"name": "reader", "linux_group": "sftp_reader"}).json()["id"]
    folder = client.post("/folders", headers={"X-SFTP-Team": second},
                         json=dict(path="/sftp/a/docs", owner="sender", group="upload", mode=448)).json()["id"]
    assert client.post("/permission-grants", json=dict(role_id=role, folder_id=folder, permission="read")).is_success
    assign(factory, ACCESS_MANAGER)
    with factory.begin() as db:
        db.delete(db.get(Member, (roots[0], second, actor)))
    assert owner.post(ADMINS, json=dict(username="reviewer", password=TEMP, root_ids=roots)).is_success
    reviewer = browser(factory)
    activate(reviewer, "reviewer")
    reviewer.headers["X-SFTP-Root"] = roots[0]
    action = PlannedAction(ActionKind.CREATE_USER, "Create alpha", {"username": "alpha", "resource_scope": "/sftp/a"},
                           requires_approval=True)
    monkeypatch.setattr(ReadOnlyManagementService, "generate_reconcile_plan_for_user",
                        Mock(return_value=ActionPlan(actions=(action,), dry_run=True)))
    job_id = client.post(BULK, json={"user_ids": [target]}).json()["job_id"]
    second_job = client.post(single(target)).json()["job_id"]
    with factory() as db:
        pending = db.scalars(select(JobAction.id).where(JobAction.job_id == second_job)).one()
    with factory() as db:
        action_id = db.scalars(select(JobAction.id).where(JobAction.job_id == job_id)).one()
    url = f"/jobs/{job_id}/actions/{action_id}/"
    reason = {"reason": "Review planned account"}
    assert client.post(url + "approve", json=reason).status_code in (403, 409)
    result = reviewer.post(url + "approve", json=reason)
    assert result.status_code == 200, result.text
    with factory.begin() as db:
        bind_worker(db, "/sftp/a")
        verify(db, db.get(Job, job_id), db.get(JobAction, action_id))
        account_row = db.get(User, target)
        account_row.roles.append(db.get(Role, role))
    with factory() as db:
        bind_worker(db, "/sftp/a")
        with pytest.raises(ReviewDenied, match="Reconciliation authority"):
            verify(db, db.get(Job, job_id), db.get(JobAction, action_id))
    assert reviewer.post(f"/jobs/{second_job}/actions/{pending}/approve", json=reason).status_code == 409
    assert reviewer.post(url + "reapprove", json=reason).status_code == 409
    assert client.post(single(target)).status_code == 403
    assert client.post(BULK, json={"user_ids": [target]}).status_code == 403
