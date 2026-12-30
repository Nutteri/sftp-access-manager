from unittest.mock import Mock

import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.database.models import AuditEvent, Folder, Job, JobAction, Role
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.linux.executor import CommandFailedError, CommandResult, RealCommandExecutor
from sftp_access_manager.linux.inventory import LinuxInventoryService
from sftp_access_manager.runtime import scheduler
from sftp_access_manager.worker.scheduled import acquire
from tests.unit.test_admin_management_api import factory

ROOT = "/sftp/a"
PROFILE = scheduler.Schedule(database_host="db.example.test", managed_root=ROOT)
SETTINGS = PROFILE.settings(SecretStr("test"))


def test_schedule_profile() -> None:
    assert scheduler.scheduled_phases(False) == ("drift", "findings")
    assert scheduler.scheduled_phases(True) == ("entitlements", "credentials", "grants", "drift", "findings")
    assert not PROFILE.process_expiry and not PROFILE.queue_repairs
    assert SETTINGS.enable_real_inventory and not SETTINGS.real_execution_enabled
    assert SETTINGS.portal_wrapping_key is None
    for extra in ({"max_actions": 0}, {"managed_root": "/etc"}, {"real_execution_enabled": True}):
        with pytest.raises(ValidationError):
            scheduler.Schedule.model_validate({**PROFILE.model_dump(), **extra})


def test_queue_review_only(factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch) -> None:
    for root, groups in ((ROOT, ["sftp_first", "sftp_second"]), ("/sftp/b", ["sftp_other"])):
        with factory.begin() as db:
            bind_worker(db, root)
            for name in groups:
                db.add(Role(name=name, linux_group=name))
    monkeypatch.setattr(LinuxInventoryService, "users", Mock(return_value=()))
    monkeypatch.setattr(LinuxInventoryService, "groups", Mock(return_value=()))
    assert scheduler.run(factory, PROFILE, SETTINGS) == 0
    with factory() as db:
        assert not db.scalar(select(Job))
        event = db.scalar(select(AuditEvent).where(AuditEvent.action == "scheduled_drift"))
        assert event and event.metadata_json["findings"] == 2
    enabled = PROFILE.model_copy(update={"queue_repairs": True, "max_actions": 1})
    for _ in range(3):
        assert scheduler.run(factory, enabled, SETTINGS) == 0
    with factory() as db:
        actions = list(db.scalars(select(JobAction)))
        assert len(actions) == 2
        assert all(a.approval_required and not a.approved and a.apply_status == "pending" for a in actions)
        assert all(j.payload["managed_root"] == ROOT for j in db.scalars(select(Job)))
        assert {a.action["parameters"]["group"] for a in actions} == {"sftp_first", "sftp_second"}


def test_failure_isolation(factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch) -> None:
    profile = PROFILE.model_copy(update={"process_expiry": True, "queue_repairs": True})
    monkeypatch.setattr(scheduler, "scan", Mock(side_effect=RuntimeError("sensitive exception")))
    assert scheduler.run(factory, profile, SETTINGS) == 1
    with factory() as db:
        events = list(db.scalars(select(AuditEvent).where(AuditEvent.actor == "scheduler")))
        assert len(events) == 5
        assert any(e.action == "scheduled_findings" and e.result == "success" for e in events)
        failures = [e for e in events if e.result == "failed"]
        assert len(failures) == 1 and failures[0].metadata_json == {"error_type": "RuntimeError"}
        assert not db.scalar(select(Job))


def test_busy_or_unregistered(factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch) -> None:
    with factory() as db, pytest.raises(ValueError):
        acquire(db, "/sftp/missing")
    monkeypatch.setattr(scheduler, "acquire", Mock(return_value=False))
    assert scheduler.run(factory, PROFILE, SETTINGS) == 0
    with factory() as db:
        assert not db.scalar(select(Job))


@pytest.mark.parametrize(("detail", "success"), [
    ("No such file or directory", True),
    ("Permission denied", False),
    ("Permission denied\nstat: No such file or directory", False),
])
def test_scheduled_stat_failure(factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch,
                                detail: str, success: bool) -> None:
    path = ROOT + "/upload"
    with factory.begin() as db:
        bind_worker(db, ROOT)
        db.add(Folder(path=path, owner="owner", group="team", mode=0o700))
    monkeypatch.setattr(LinuxInventoryService, "users", Mock(return_value=()))
    monkeypatch.setattr(LinuxInventoryService, "groups", Mock(return_value=()))
    stat = ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", path)
    result = CommandResult(stat, 1, "", f"stat: cannot statx '{path}': {detail}\n", False)
    command = Mock(side_effect=CommandFailedError(result))
    monkeypatch.setattr(RealCommandExecutor, "run", command)
    assert scheduler.run(factory, PROFILE, SETTINGS) == (0 if success else 1)
    assert command.call_count == 2  # independent planner and health transactions
    assert all(call.args == (stat,) for call in command.call_args_list)
    with factory() as db:
        event = db.scalars(select(AuditEvent).where(AuditEvent.action == "scheduled_drift")).one()
        if success:
            assert event.result == "success" and event.metadata_json["findings"] == 1
            assert event.metadata_json["queued"] == 0
        else:
            assert event.result == "failed" and event.metadata_json == {"error_type": "ReadOnlyManagementError"}
        assert not db.scalar(select(Job))


def test_scheduler_observes_and_rechecks_directory(factory: sessionmaker[Session],
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime, timedelta

    from sftp_access_manager.core.health import Check, compare, record, summarize
    from sftp_access_manager.database.models import Finding
    from sftp_access_manager.worker.scheduled import Scan

    check = Check("folder", "canary", ROOT + "/canary", "team", "Directory", "stat", ("directory",), "1")
    at = datetime.now(UTC) - timedelta(minutes=2)
    reports = []
    for value in (("absent",), None, ("directory",)):
        evidence = record(check, None, value, at)
        reports.append(summarize(ROOT, [compare(check, evidence, at)], at))
        at += timedelta(minutes=1)
    monkeypatch.setattr("sftp_access_manager.core.resource_health.resource_health", Mock(side_effect=reports))
    monkeypatch.setattr(scheduler, "scan", Mock(return_value=Scan(0, 0, 0, 0, None)))
    for expected in ("open", "open", "resolved"):
        assert scheduler.run(factory, PROFILE, SETTINGS) == 0
        with factory() as db:
            finding = db.scalars(select(Finding).where(Finding.rule == "drift")).one()
            assert finding.state == expected
            opened = db.scalars(select(AuditEvent).where(AuditEvent.action == "finding.opened",
                                                         AuditEvent.target_id == finding.id)).one()
            assert opened.actor == "scheduler" and opened.details["coverage"] == "fresh"
            assert opened.details["state"] == "open" and opened.details["rule"] == "drift"
