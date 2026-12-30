from datetime import timedelta
from unittest.mock import Mock, patch

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.apply import membership_refusal
from sftp_access_manager.core.drift import missing_membership_item
from sftp_access_manager.core.findings import ingest
from sftp_access_manager.core.health import Check, compare, record, summarize
from sftp_access_manager.core.membership_repair import addition_parameters, legacy_cancellation
from sftp_access_manager.database.models import AuditEvent, Finding, Job, JobAction, Role
from sftp_access_manager.linux.inventory import LinuxGroupInventory
from tests.unit.test_admin_management_api import factory
from tests.unit.test_key_retirement import AT, NAME, NOW, ROOT, setup
from tests.unit.test_operational_hardening import assigned


def test_scoped_plan_and_identity_changes() -> None:
    user = assigned()
    user.enabled = True
    role, = user.roles
    role.id, role.enabled = "r", True
    action = missing_membership_item(user, role, (), ROOT, 1010, 1050).suggested_planned_action
    assert action and action.requires_approval and action.parameters["review_scopes"] == [ROOT]
    with patch.object(Role, "permission_grants", [
        Mock(access_enabled=True, root_id="a", folder=Mock(root_id="a", path=path))
        for path in (ROOT + "/z", ROOT + "/a")
    ]):
        params = addition_parameters(user, role, ROOT, 1010, 1050)
        assert params["review_scopes"] == [ROOT + "/a", ROOT + "/z"]
        assert params["role_id"] == role.id and params["user_id"] == user.id
        with pytest.raises(ValueError):
            addition_parameters(user, role, "/sftp/b", 1010, 1050)
    assert not missing_membership_item(user, role, (), ROOT, 1010, 1051).suggested_planned_action
    role.root_id = "other"
    assert not missing_membership_item(user, role, (), ROOT, 1010, 1050).suggested_planned_action


def test_execution_rechecks_approved_membership() -> None:
    user = assigned()
    user.enabled = True
    role, = user.roles
    role.id, role.enabled = "r", True
    action = missing_membership_item(user, role, (), ROOT, 1010, 1050).suggested_planned_action
    assert action is not None
    repo = Mock(session=Mock(info={"root_path": ROOT, "root_id": "a"}))
    with patch("sftp_access_manager.core.apply.RoleRepository") as roles, patch(
            "sftp_access_manager.core.apply.UserRepository") as users:
        roles.return_value.get_by_group.return_value = role
        users.return_value.get_by_username.return_value = user
        assert membership_refusal(action, repo) is None
        with patch.object(Role, "permission_grants", [
            Mock(access_enabled=True, root_id="a", folder=Mock(root_id="a", path=ROOT+"/late"))
        ]):
            assert membership_refusal(action, repo)
        role.managed_gid = 1051
        assert membership_refusal(action, repo)
        role.managed_gid = 1050
        user.id = "new"
        assert membership_refusal(action, repo)
        user.id = "u"
        user.enabled = False
        assert membership_refusal(action, repo)


def test_only_untouched_legacy_actions_can_be_closed() -> None:
    db = Mock(info={"root_path": ROOT, "root_id": "a"})
    item = Finding(id="f", root_id="a", state="awaiting_approval", rule="drift", identity="x", active_key="x",
                   comparison=dict(collector="group", kind="account", name=NAME, property="Roles"))
    job = Job(id="j", root_id="a", status="pending", kind="reconcile", dry_run=False,
              payload=dict(workflow="finding_repair", finding_id="f", managed_root=ROOT, requester_id="author"),
              result={"submission": {"principal_id": "author"}})
    action = JobAction(job_id="j", action_kind="add_user_to_group", canonical_action_kind="add_group_membership",
                       resource_type="group_membership", resource_id=NAME+":sftp_upload", approval_required=True,
                       apply_status="pending", execution_attempts=0,
                       action=dict(kind="add_user_to_group", parameters=dict(username=NAME, group="sftp_upload")))
    with patch("sftp_access_manager.core.review_authority.validate_submission"):
        assert legacy_cancellation(db, item, job, [action], "review")
        for key, value in (("execution_attempts", 1), ("approved", True), ("managed_root", ROOT),
                           ("job_id", "other"), ("action_kind", "remove_user_from_group")):
            with patch.object(action, key, value):
                assert not legacy_cancellation(db, item, job, [action], "review")
    assert not legacy_cancellation(db, item, job, [action], "review")


@pytest.mark.parametrize("fault", ["none", "gid", "uid", "membership", "approval", "missing", "reused"])
def test_membership_retirement(factory: sessionmaker[Session], fault: str) -> None:
    with factory.begin() as db:
        service, _, deletion, _ = setup(db)
        db.add(Role(name="upload", linux_group="sftp_upload", managed_gid=1050))
        check = Check("account", "target", NAME, "owner", "Roles", "group", ("upload",), "v")
        ev = record(check, None, (), NOW - timedelta(minutes=5))
        ingest(db, summarize(ROOT, [compare(check, ev, NOW)], NOW), None)
        kind = "disable_user"
        job = Job(kind="reconcile", status="succeeded", dry_run=False, payload=dict(
            user_id="target", username=NAME, managed_root=ROOT, operation=kind))
        db.add(job)
        db.flush()
        db.add(JobAction(job_id=job.id, action_index=0, action_kind=kind, canonical_action_kind=kind,
                         managed_root=ROOT, resource_scope=ROOT, planned_action_hash="a"*64,
                         action=dict(kind=kind, parameters=dict(resource_scope=ROOT, username=NAME,
                                     user_id="target", uid=1235 if fault=="uid" else 1234,
                                     remove_groups={"sftp_upload":1050})),
                         approved=fault!="approval", approved_by="review", approved_at=AT-timedelta(minutes=4),
                         apply_status="applied", execution_attempts=1, applied_by="worker",
                         applied_at=AT-timedelta(minutes=3)))
        db.flush()
        if fault == "reused":
            service.get_inventory_users.return_value.append(Mock(username="new", uid=1234))
        service.get_inventory_groups.return_value = [] if fault == "missing" else [
            LinuxGroupInventory("sftp_upload", 1051 if fault=="gid" else 1050, (NAME,) if fault=="membership" else ())]
        for _ in range(2):
            ingest(db, summarize(ROOT, [], NOW), None, service)
            db.flush()
        events = [e for e in db.scalars(select(AuditEvent)) if (e.details or {}).get("outcome")=="membership_retirement_verified"]
        assert len(events) == int(fault == "none")
        if events:
            assert events[0].details["job_id"] == deletion.job_id
            assert events[0].details["removal_jobs"] == [job.id]
