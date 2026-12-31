"""Root-scoped grant enforcement regression coverage."""
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, patch

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from tests.unit.test_people import ADMINS, TEMP, activate, browser, factory, setup_admin
from sftp_access_manager.core.review_authority import stamp_submission
from sftp_access_manager.database.models import Principal

from sftp_access_manager.core import grant_cutoff as cutoff
from sftp_access_manager.core.apply import deserialize_planned_action
from sftp_access_manager.core.expiry_policy import authorized
from sftp_access_manager.core.grant_batch import expire_due
from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.linux.inventory import PosixAclEntry
from sftp_access_manager.worker.queue import eligible
from sftp_access_manager.core.job_lifecycle import decide, DecisionConflict
from sftp_access_manager.core.grant_lifecycle import GrantConflict, change_grant, preview_grant
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.models import ActionPlan
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.models import Job, JobAction, ManagedSftpRoot, PermissionGrant
from sftp_access_manager.database.repositories import (
    FolderRepository, PermissionGrantRepository, RoleRepository, UserRepository,
)
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.linux.inventory import LinuxUserInventory

ROOT = "/sftp/a"


@pytest.fixture
def db() -> Session:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = Session(engine, autoflush=False)
    session.add(ManagedSftpRoot(path=ROOT))
    session.flush()
    return session


def setup_grant(db: Session) -> tuple[Mock, PermissionGrant]:
    bind_worker(db, ROOT)
    role = RoleRepository(db).create(name="writers", linux_group="sftp_writers")
    folder = FolderRepository(db).create(path=ROOT+"/data/files", owner="root", group="root", mode=0o700)
    users = UserRepository(db)
    users.add_role(users.create(username="alice"), role)
    grant = PermissionGrantRepository(db).create(role=role, folder=folder, permission="write")
    inventory = Mock(managed_root=ROOT)
    inventory.grant_inventory.return_value = ()
    inventory.project_grant.return_value = ActionPlan(actions=(), dry_run=True)
    inventory.get_inventory_users.return_value = [LinuxUserInventory("alice", 25571, 991, "", "/", "/sbin/nologin")]
    return inventory, grant


def test_reduced_and_retained(db: Session) -> None:
    service, grant = setup_grant(db)
    assert preview_grant(db, service, grant, "update", "read", "admin").targets
    other = RoleRepository(db).create(name="other", linux_group="sftp_other")
    UserRepository(db).add_role(grant.role.users[0], other)
    PermissionGrantRepository(db).create(role=other, folder=grant.folder, permission="write")
    assert not preview_grant(db, service, grant, "disable", None, "admin").targets
    service.get_inventory_users.return_value *= 2
    with pytest.raises(GrantConflict):
        preview_grant(db, service, grant, "disable", None, "admin",
                      excluded=frozenset(g.id for g in grant.folder.permission_grants))


def test_expired_sequence(db: Session) -> None:
    service, grant = setup_grant(db)
    db.info["enforce_expiry"] = True
    grant.expires_at = datetime.now(UTC) - timedelta(minutes=2)
    db.flush()
    assert expire_due(db, service) == 1
    db.flush()
    job, = db.scalars(select(Job))
    stop, check = db.scalars(select(JobAction).order_by(JobAction.action_index))
    first, last = map(deserialize_planned_action, (stop.action, check.action))
    assert authorized(db, stop, first)
    with pytest.raises(ValueError):
        cutoff.require_step(db, job, check, last)
    with pytest.raises(GrantConflict):
        change_grant(db, service, role=grant.role, folder=grant.folder, actor="admin",
                     reason="test", operation="delete", grant=grant)
    with patch("sftp_access_manager.linux.host_accounts.account") as account, patch(
            "sftp_access_manager.linux.executor.disconnect_sftp_sessions") as disconnect:
        with pytest.raises(ValueError):
            cutoff.execute(db, job, stop, first, Mock(), HostRoot(ROOT), "worker")
        disconnect.assert_not_called()
        account.return_value = service.get_inventory_users()[0]
        cutoff.execute(db, job, stop, first, Mock(), HostRoot(ROOT), "worker")
        disconnect.assert_called_once_with(HostRoot(ROOT), "alice", 25571)
    stop.apply_status = "applied"
    db.flush()
    assert authorized(db, check, last)
    with patch("sftp_access_manager.core.filesystem_access.FilesystemVerification.verify") as verify:
        with pytest.raises(ValueError):
            cutoff.execute(db, job, check, last, Mock(), None, "worker")
        verify.return_value.status = "compliant"
        cutoff.execute(db, job, check, last, Mock(), None, "worker")
    grant.role.users[0].username = "renamed"
    with pytest.raises(ValueError):
        cutoff.require_step(db, job, check, last)


def test_group_review(factory: sessionmaker[Session]) -> None:
    owner, admin, identifier, roots = setup_admin(factory)
    assert owner.post(ADMINS, json=dict(username="reviewer", password=TEMP, root_ids=roots)).is_success
    reviewer = browser(factory)
    activate(reviewer, "reviewer")
    reviewer.headers["X-SFTP-Root"] = roots[0]
    with factory.begin() as db:
        service, grant = setup_grant(db)
        review = preview_grant(db, service, grant, "disable", None, "admin")
        job = change_grant(db, service, role=grant.role, folder=grant.folder, actor="admin",
                           operation="disable", reason="withdraw", grant=grant, review=review)
        stamp_submission(db, job, db.get(Principal, identifier))
        first = db.scalar(select(JobAction).where(JobAction.job_id == job.id, JobAction.action_index == 0))
        url = f"/jobs/{job.id}/actions/{first.id}/approve"
        body = {"reason": "reviewed"}
        digest = job.result["submission"]["plan"]
    assert reviewer.post(url, json=body).status_code == 409
    body["cutoff_digest"] = digest
    assert admin.post(url, json=body).status_code == 409
    response = reviewer.post(url, json=body)
    assert response.is_success, response.text
    with factory() as db:
        bind_worker(db, ROOT)
        actions = list(db.scalars(select(JobAction)))
        assert len(actions) == 2 and all(a.approved_by == "reviewer" for a in actions)


def test_batch_waits_for_both_roles(db: Session) -> None:
    service, grant = setup_grant(db)
    second = RoleRepository(db).create(name="second", linux_group="sftp_second")
    UserRepository(db).add_role(grant.role.users[0], second)
    other = PermissionGrantRepository(db).create(role=second, folder=grant.folder, permission="read")
    service.grant_inventory.return_value = tuple(
        PosixAclEntry(grant.folder.path, "group", role.linux_group, "rwx")
        for role in (grant.role, second))
    service.project_grant = ReadOnlyManagementService.project_grant
    db.info["enforce_expiry"] = True
    grant.expires_at = other.expires_at = datetime.now(UTC) - timedelta(minutes=2)
    db.flush()
    assert expire_due(db, service) == 2
    db.flush()
    first = eligible(db, enforce_expiry=True)
    assert first and first.action_kind == "remove_acl"
    first.apply_status = "applied"
    db.flush()
    stop = db.scalar(select(JobAction).where(JobAction.job_id == first.job_id, JobAction.action_index == 1))
    assert eligible(db, stop.id, enforce_expiry=True) is None
    sibling = eligible(db, enforce_expiry=True)
    assert sibling and sibling.action_kind == "remove_acl" and sibling.job_id != first.job_id
    sibling.apply_status = "applied"
    db.flush()
    assert eligible(db, stop.id, enforce_expiry=True) == stop
    with pytest.raises(DecisionConflict):
        decide(db, db.get(Job, first.job_id), [first, stop], actor="admin", decision="retire",
               reason="test", action_id=None)


def test_downgrade_and_changed_scope(db: Session) -> None:
    service, grant = setup_grant(db)
    service.grant_inventory.return_value = (
        PosixAclEntry(grant.folder.path, "group", grant.role.linux_group, "rwx"),)
    service.project_grant = ReadOnlyManagementService.project_grant
    review = preview_grant(db, service, grant, "update", "read", "admin")
    job = change_grant(db, service, role=grant.role, folder=grant.folder, actor="admin", grant=grant,
                       reason="test", operation="update", permission="read", review=review)
    actions = list(db.scalars(select(JobAction).order_by(JobAction.action_index)))
    assert [a.action_kind for a in actions] == ["set_acl", "set_default_acl", *cutoff.NAMES]
    assert not authorized(db, actions[-2], deserialize_planned_action(actions[-2].action))
    cutoff.validate(db, job)
    db.info["root_path"] = "/sftp/b"
    with pytest.raises(ValueError):
        cutoff.validate(db, job)


def test_replacement_preserves_unfinished_cutoff(db: Session) -> None:
    service, grant = setup_grant(db)
    review = preview_grant(db, service, grant, "disable", None, "admin")
    job = change_grant(db, service, role=grant.role, folder=grant.folder, actor="admin",
                       operation="disable", reason="withdraw", grant=grant, review=review)
    job.status = "failed"
    db.flush()
    service.grant_plan.return_value = ActionPlan(actions=(), dry_run=True)
    successor = change_grant(db, service, role=grant.role, folder=grant.folder, actor="admin",
                             operation="reconcile", reason="verified recovery")
    db.flush()
    assert job.status == "retired" and job.result["replacement_job"] == successor.id
    assert successor.payload["cutoff_targets"] == job.payload["cutoff_targets"]
    assert cutoff.outstanding(db, grant.role, grant.folder) == successor
    assert not successor.result.get("reviews")
    assert not db.scalar(select(JobAction).where(JobAction.job_id == job.id,
                                                 JobAction.lifecycle_closed.is_(False)))


def test_health_escalation_and_verified_resolution(db: Session) -> None:
    from sftp_access_manager.core.resource_health import resource_health
    from sftp_access_manager.core.findings import ingest, identity
    from sftp_access_manager.database.models import Finding
    service, grant = setup_grant(db)
    service.expected_selinux_context = None
    review = preview_grant(db, service, grant, "disable", None, "admin")
    job = change_grant(db, service, role=grant.role, folder=grant.folder, actor="admin",
                       operation="disable", reason="withdraw", grant=grant, review=review)
    job.created_at = datetime.now(UTC) - timedelta(minutes=11)
    db.flush()
    with patch("sftp_access_manager.core.health_inventory.Observations.accounts"), patch(
            "sftp_access_manager.core.health_inventory.Observations.folder"):
        report = resource_health(db, service, True)
        row, = [r for r in report.checks if r.property == "Session cutoff " + job.id]
        assert row.difference and row.evidence.observed == ("overdue",)
        ingest(db, report, None)
        db.flush()
        item = db.scalar(select(Finding).where(Finding.identity == identity(row, "drift")))
        assert item.severity == "critical" and item.state == "open"
        job.status = "failed"
        db.flush()
        ingest(db, resource_health(db, service, True), None)
        assert item.state == "open"
        job.status = "succeeded"
        db.flush()
        ingest(db, resource_health(db, service, True), None)
        assert item.state == "resolved"


def test_finding_reproduces_its_own_cutoff_plan(factory: sessionmaker[Session]) -> None:
    from sftp_access_manager.core.resource_health import resource_health
    from sftp_access_manager.core.findings import ingest, identity
    from sftp_access_manager.core.remediation import propose, submit
    from sftp_access_manager.core.drift import unexpected_acl_item
    from sftp_access_manager.database.models import Finding
    _, _, identifier, _ = setup_admin(factory)
    with factory.begin() as db, patch("sftp_access_manager.core.health_inventory.Observations.accounts"):
        service, grant = setup_grant(db)
        grant.enabled = False
        db.flush()
        service.expected_selinux_context = None
        service.health_metadata.return_value = Mock(file_type="directory", path=grant.folder.path, mode=0o700)
        folder = grant.folder
        entry = PosixAclEntry(folder.path, "group", grant.role.linux_group, "rwx")
        service.get_inventory_acls.return_value = tuple(
            PosixAclEntry(folder.path, kind, None, "rwx") for kind in ("user", "group", "other", "mask")
        ) + (entry,)
        service.grant_inventory.return_value = (entry,)
        service.generate_drift_report.return_value.items = (unexpected_acl_item(folder, entry, grant.role),)
        report = resource_health(db, service, True)
        row, = [r for r in report.checks if r.property == "Access ACL"]
        ingest(db, report, None)
        db.flush()
        item = db.scalar(select(Finding).where(Finding.identity == identity(row, "drift")))
        plan = propose(db, service, item)
        assert [a.kind.value for a in plan.actions] == ["remove_acl", *cutoff.NAMES]
        job = submit(db, item, db.get(Principal, identifier), plan, "remove excess access")
        db.flush()
        assert propose(db, service, item).digest == plan.digest
        cutoff.validate(db, job)
