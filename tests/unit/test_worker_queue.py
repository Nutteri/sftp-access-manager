"""Exercise dispatch with a simulated Linux group and a controlled clock."""
from datetime import datetime, timedelta
from threading import Event
from sftp_access_manager.linux.groups import EnsureGroupResult
from sftp_access_manager.linux.executor import CommandResult

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.execution_policy import ExecutionCapability
from sftp_access_manager.api.app import approve_job_action_metadata
from sftp_access_manager.linux.executor import validate_worker_mount
from sftp_access_manager.core.models import ActionPlan
from sftp_access_manager.database.models import AuditEvent, Job, JobAction, Role, WorkerSlot
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.runtime.profiles import WorkerProfile
from sftp_access_manager.runtime.worker import build_worker, run, tick
from sftp_access_manager.worker.dispatch import dispatch
from sftp_access_manager.worker.queue import claim_one
from sftp_access_manager.worker.reconcile_job import persist_workflow_reconcile_job
from tests.unit.test_admin_management_api import factory
from tests.unit.test_worker_apply import approve_action, create_group_action

ROOT = "/sftp/a"
PROFILE = WorkerProfile(database_host="test", managed_root=ROOT, real_execution_enabled=True,
                        capabilities=(ExecutionCapability.GROUP_CREATE,))


@pytest.fixture()
def calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    invoked: list[str] = []

    def execute(group: str, **kwargs: object) -> EnsureGroupResult:
        invoked.append(group)
        if "gid" in kwargs:
            command_with_id = ("groupadd", "--gid", str(kwargs["gid"]), "--", group)
            return EnsureGroupResult(group, command_with_id, CommandResult(command_with_id, 0, "", "", False), True)
        command = ("groupadd", group)
        return EnsureGroupResult(group, command, CommandResult(command, 0, "", "", False), False, True)

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", execute)
    for module in ("queue", "dispatch", "runtime"):
        path = "runtime.worker" if module == "runtime" else "worker." + module
        monkeypatch.setattr("sftp_access_manager." + path + ".clock", lambda db: datetime(2026, 1, 1))
    return invoked


def seed(factory: sessionmaker[Session], *, two: bool = False) -> list[str]:
    with factory.begin() as db:
        bind_worker(db, ROOT)
        names = ["managed_a", "managed_b"] if two else ["managed_a"]
        for name in names:
            db.add(Role(name=name, linux_group=name))
        _, records = persist_workflow_reconcile_job(
            db, managed_root=ROOT, payload={"managed_root": ROOT}, actor="admin",
            plan=ActionPlan(actions=tuple(create_group_action(name) for name in names), dry_run=True))
        for record in records:
            approve_action(db, record.id)
        return [r.id for r in records]


def test_crash_recovery_and_retry(factory: sessionmaker[Session], calls: list[str]) -> None:
    first, second = seed(factory, two=True)
    with factory.begin() as db:
        claim = claim_one(build_worker(db, PROFILE), "one", 120)
        assert claim and claim.action_id == first
    with factory() as db:
        assert dispatch(build_worker(db, PROFILE), "one", claim, 120) == "applied"
        db.rollback()  # Host operation completed, transaction did not.
    assert tick(factory, PROFILE, "two") == "idle"
    with factory.begin() as db:
        slot = db.scalars(select(WorkerSlot)).one()
        slot.claimed_at -= timedelta(minutes=5)
    assert tick(factory, PROFILE, "two") == "idle"
    assert tick(factory, PROFILE, "two") == "idle"
    with factory.begin() as db:
        assert dispatch(build_worker(db, PROFILE), "one", claim, 120) == "lost"
        action = db.get(JobAction, first)
        assert action.apply_status == "failed" and "Interrupted" in action.apply_error
        incident = db.scalars(select(AuditEvent).where(
            AuditEvent.action == "worker_interrupted", AuditEvent.target_id == first)).one()
        assert incident.result == "review_required"
        assert incident.metadata_json["host_outcome"] == "unknown"
        assert incident.metadata_json["committed_attempts"] == action.execution_attempts == 0
        assert incident.metadata_json["claim_state"] == "claimed"
        assert incident.metadata_json["claimed_at"]
        assert db.get(Job, action.job_id).status == "failed"
        assert db.get(JobAction, second).execution_attempts == 0
        with pytest.raises(HTTPException) as rejection:
            approve_job_action_metadata(db, job_id=action.job_id, action_id=first,
                                        approved_by="admin", reason="duplicate")
        assert rejection.value.status_code == 409
        from sftp_access_manager.database.repositories import PrincipalRepository
        bind_worker(db, ROOT)
        db.info["review_actor"] = PrincipalRepository(db).get_by_username("admin")
        approve_job_action_metadata(db, job_id=action.job_id, action_id=first,
                                    approved_by="admin", reason="verified host", reapprove=True)
    assert calls == ["managed_a"]
    assert run(factory, PROFILE, Event(), once=True) == 0
    assert tick(factory, PROFILE, "two") == "applied"
    assert calls == ["managed_a", "managed_a", "managed_b"]
    with factory() as db:
        assert db.get(Job, db.get(JobAction, first).job_id).status == "succeeded"


@pytest.mark.parametrize("change", ["cancel", "dry", "preview", "unapproved", "closed", "other", "disabled"])
def test_discovery_filters(factory: sessionmaker[Session], calls: list[str], change: str) -> None:
    first, second = seed(factory, two=True)
    with factory.begin() as db:
        action = db.get(JobAction, first)
        job = db.get(Job, action.job_id)
        if change == "cancel":
            job.status = "cancelled"
        elif change == "dry":
            job.dry_run = True
        elif change == "preview":
            job.kind = "plan_policy"
        elif change == "unapproved":
            action.approved = False
        elif change == "closed":
            action.lifecycle_closed = True
    profile = PROFILE
    if change == "other":
        profile = PROFILE.model_copy(update={"managed_root": "/sftp/b"})
    if change == "disabled":
        profile = PROFILE.model_copy(update={"real_execution_enabled": False})
    assert tick(factory, profile, "worker") == "idle"
    assert not calls
    with factory() as db:
        assert db.get(JobAction, second).execution_attempts == 0
        assert db.scalars(select(WorkerSlot)).one().heartbeat_at


def test_mount_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SFTPM_WRITABLE_ROOT", "/sftp/b")
    with pytest.raises(RuntimeError, match="write boundary"):
        validate_worker_mount(ROOT)


def test_failure_requires_review(factory: sessionmaker[Session], calls: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    first, = seed(factory)

    def fail(group: str, **kwargs: object) -> None:
        calls.append(group)
        raise RuntimeError("Host operation failed")

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", fail)
    assert tick(factory, PROFILE, "worker") == "failed"
    assert tick(factory, PROFILE, "worker") == "idle"
    assert calls == ["managed_a"]
    with factory() as db:
        action = db.get(JobAction, first)
        assert action.apply_status == "failed" and action.execution_attempts == 1
        assert db.get(Job, action.job_id).status == "failed"


def test_revalidate_and_stop(factory: sessionmaker[Session], calls: list[str]) -> None:
    first, = seed(factory)
    with factory.begin() as db:
        claim = claim_one(build_worker(db, PROFILE), "first", 120)
        assert claim
    with factory.begin() as db:
        db.get(JobAction, first).planned_action_hash = "0" * 64
    with factory.begin() as db:
        assert dispatch(build_worker(db, PROFILE), "first", claim, 120) == "refused"
    stop = Event()
    stop.set()
    assert run(factory, PROFILE, stop) == 0
    assert not calls


def test_replaced_approval_after_claim(factory: sessionmaker[Session], calls: list[str]) -> None:
    first, = seed(factory)
    with factory.begin() as db:
        claim = claim_one(build_worker(db, PROFILE), "one", 120)
        assert claim
    with factory.begin() as db:
        action = db.get(JobAction, first)
        assert action
        action.approval_reason = "Different approval"
    with factory.begin() as db:
        assert dispatch(build_worker(db, PROFILE), "one", claim, 120) == "refused"
    assert not calls


@pytest.mark.parametrize("terminal", ["cancelled", "rejected", "retired", "succeeded"])
def test_expired_claim_cannot_reopen_job(factory: sessionmaker[Session], calls: list[str], terminal: str) -> None:
    identifier, = seed(factory)
    with factory.begin() as db:
        claim = claim_one(build_worker(db, PROFILE), "original", 120)
        assert claim
    with factory.begin() as db:
        action = db.get(JobAction, identifier)
        db.get(Job, action.job_id).status = terminal
        db.scalars(select(WorkerSlot)).one().claimed_at -= timedelta(minutes=5)
    assert tick(factory, PROFILE, "replacement") == "idle"
    assert tick(factory, PROFILE, "replacement") == "idle"
    with factory.begin() as db:
        assert dispatch(build_worker(db, PROFILE), "original", claim, 120) == "lost"
        action = db.get(JobAction, identifier)
        assert db.get(Job, action.job_id).status == terminal
        assert action.execution_attempts == 0
    assert not calls
