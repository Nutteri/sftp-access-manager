from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.deprovision import retirement_plan, validate_stage
from sftp_access_manager.core.login_evidence import observed
from sftp_access_manager.core.models import ActionKind
from sftp_access_manager.database.models import AuditEvent, Role, User
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.linux.deprovision import apply_deprovision
from sftp_access_manager.linux.executor import CommandResult
from sftp_access_manager.runtime.release_evidence import phase_healthy
from sftp_access_manager.worker.phase_journal import start, unfinished
from sftp_access_manager.worker.scheduled import record
from tests.unit.test_admin_management_api import factory
from tests.unit.test_api import RetirementExecutor


class Groups(RetirementExecutor):
    gid = 1050
    member = True

    def run(self, args: Sequence[str]) -> CommandResult:
        cmd = tuple(args)
        if cmd[-2:] == ("group", "sftp_upload"):
            output = f"sftp_upload:x:{self.gid}:alice"
        elif cmd == ("id", "-nG", "alice"):
            output = "primary sftp_upload" if self.member else "primary"
        elif cmd == ("gpasswd", "-d", "alice", "sftp_upload"):
            assert self.expired
            self.member = False
            output = ""
        else:
            return super().run(args)
        self.commands.append(cmd)
        return CommandResult(cmd, 0, output, "", False)


def assigned() -> User:
    return User(id="u", root_id="a", username="alice",
                roles=[Role(root_id="a", name="upload", linux_group="sftp_upload", managed_gid=1050)])


def test_cleanup_after_expiry_only() -> None:
    user = assigned()
    action, = retirement_plan(user, ActionKind.DISABLE_USER, 1001, "/sftp", "Retire").actions
    assert action.parameters["remove_groups"] == {"sftp_upload": 1050}
    host = Groups()
    apply_deprovision(action, host, audit=Mock(), cleanup=True)
    apply_deprovision(action, host, audit=Mock(), cleanup=True)
    assert not host.member and len(user.roles) == 1
    assert sum(c[0] == "gpasswd" for c in host.commands) == 1
    for stage in (ActionKind.SUSPEND_USER, ActionKind.DISABLE_USER):
        host = Groups()
        plan, = retirement_plan(user, stage, 1001, "/sftp", "Test").actions
        apply_deprovision(plan, host, audit=Mock(), cleanup=stage == ActionKind.SUSPEND_USER)
        assert host.member and host.expired


def test_wrong_group_cannot_be_removed() -> None:
    user = assigned()
    action, = retirement_plan(user, ActionKind.DISABLE_USER, 1001, "/sftp", "Retire").actions
    host = Groups()
    host.gid += 1
    with pytest.raises(ValueError):
        apply_deprovision(action, host, audit=Mock(), cleanup=True)
    assert host.member and host.expired
    deferred, = retirement_plan(user, ActionKind.DISABLE_USER, 1001, "/sftp", "Retire", may_remove=False).actions
    assert deferred.parameters["defer_memberships"] and "remove_groups" not in deferred.parameters
    apply_deprovision(deferred, host, audit=Mock(), cleanup=True)
    assert host.member and host.expired
    action.parameters["remove_groups"] = {"wheel": 1050}
    with pytest.raises(ValueError):
        validate_stage(action, ("/sftp",))
    user.roles[0].root_id = "other"
    with pytest.raises(ValueError):
        retirement_plan(user, ActionKind.DISABLE_USER, 1001, "/sftp", "Retire")


def test_login_probe_requires_fresh_scoped_evidence() -> None:
    now = datetime.now(UTC)
    user = assigned()
    user.updated_at = now.replace(tzinfo=None)
    row = AuditEvent(root_id="a", target_id="u", result="blocked", timestamp=now,
                     metadata_json={"uid": 1001, "revision": user.updated_at.isoformat()})
    assert observed(row, user, 1001, now) == ("blocked",)
    assert observed(row, user, 1002, now) is None
    assert observed(row, user, 1001, now+timedelta(minutes=15)) is None
    assert observed(row, user, 1001, now-timedelta(seconds=1)) is None
    row.result = "unblocked"
    assert observed(row, user, 1001, now) == ("unblocked",)
    row.root_id = "b"
    assert observed(row, user, 1001, now) is None
    row.root_id = "a"
    user.updated_at += timedelta(seconds=1)
    assert observed(row, user, 1001, now) is None


def test_abandoned_phase_recorded_once(factory: sessionmaker[Session]) -> None:
    with factory.begin() as db:
        bind_worker(db, "/sftp/a")
        start(db, "findings")
    with factory.begin() as db:
        bind_worker(db, "/sftp/a")
        pending = unfinished(db, "findings")
        assert pending and not unfinished(db, "drift")
        assert not phase_healthy(db, "findings", pending.timestamp, signoff=True)
        start(db, "findings")
        db.flush()
        record(db, "findings", "success", {"differences": 0, "incomplete": 0})
    with factory.begin() as db:
        bind_worker(db, "/sftp/a")
        assert not unfinished(db, "findings")
        failed, = db.scalars(select(AuditEvent).where(AuditEvent.result == "failed"))
        assert failed.metadata_json == {"error_type": "Interrupted", "start_id": pending.id}
        assert phase_healthy(db, "findings", datetime.now(UTC).replace(tzinfo=None), signoff=True)
