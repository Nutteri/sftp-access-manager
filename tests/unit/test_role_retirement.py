from collections.abc import Sequence

import pytest
from sqlalchemy.orm import Session, sessionmaker

from tests.unit.test_admin_management_api import factory
from tests.unit.test_worker_apply import approve_action
from sftp_access_manager.core.execution_policy import ExecutionPolicy, ExecutionPolicyMode, ExecutionCapability
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.role_lifecycle import deletion
from sftp_access_manager.core.models import ActionPlan
from sftp_access_manager.database.repositories import RoleRepository
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.worker.reconcile_job import persist_workflow_reconcile_job
from sftp_access_manager.worker.apply import WorkerApplyService

from sftp_access_manager.core.drift import DriftDetectionService
from sftp_access_manager.database.models import Role
from sftp_access_manager.rbac.action_scope import review_metadata_for_action
from unittest.mock import Mock
from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.core.role_lifecycle import validate_delete
from sftp_access_manager.linux.executor import CommandFailedError, CommandResult, CommandNotAllowedError, RealCommandExecutor
from sftp_access_manager.linux.group_retirement import retire_group


def test_only_active_role_can_generate_scoped_group_creation() -> None:
    root = "/sftp/a"
    role = Role(name="invoices", linux_group="sftp_invoices", id="role", root_id="a", enabled=False)
    service = DriftDetectionService(Mock(), Mock(), managed_roots=(root,))
    assert not service._missing_groups([role], {})
    role.enabled = True
    item, = service._missing_groups([role], {})
    assert item.suggested_planned_action
    review = review_metadata_for_action(item.suggested_planned_action, managed_roots=(root,))
    assert review.resource_scope == review.managed_root == root
    assert review.resource_id == role.id


class LocalGroups:
    enable_real_execution = True

    def __init__(self) -> None:
        self.entry = "sftp_invoices:x:1248:\n"
        self.other = "root:x:0:\n"
        self.passwd = "root:x:0:0::/:/bin/sh\n"
        self.deletions = 0

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        if command == ("groupdel", "--", "sftp_invoices"):
            self.deletions += 1
            self.entry = ""
            data = ""
        elif command == ("getent", "passwd"):
            data = self.passwd
        elif command == ("getent", "-s", "files", "group"):
            data = self.other + self.entry
        else:
            assert command[-1] in ("sftp_invoices", "1248")
            if not self.entry:
                raise CommandFailedError(CommandResult(command, 2, "", "", False))
            data = self.entry
        return CommandResult(command, 0, data, "", False)


@pytest.fixture(autouse=True)
def receipts(monkeypatch: pytest.MonkeyPatch) -> dict[int, str]:
    from sftp_access_manager.linux import group_retirement as retirement
    records: dict[int, str] = {}

    def record(root: HostRoot, group: str, gid: int, operation: str) -> None:
        assert operation == "reserve_gid"
        records.setdefault(gid, root.group + ":" + group)

    monkeypatch.setattr(retirement, "request_manager", record)
    monkeypatch.setattr(retirement, "reservations", lambda: records)
    return records


@pytest.mark.parametrize("stale", ["restored", "gid", "job", "none"])
def test_worker_rechecks_role_before_deletion(factory: sessionmaker[Session], stale: str) -> None:
    root = "/sftp/a"
    executor = LocalGroups()
    with factory.begin() as db:
        bind_worker(db, root)
        role = Role(name="invoices", linux_group="sftp_invoices", enabled=False, managed_gid=1248)
        db.add(role)
        db.flush()
        identifier = role.id
        job, records = persist_workflow_reconcile_job(
            db, managed_root=root, actor="manager", payload={"operation": "delete_role", "role_id": identifier},
            plan=ActionPlan(actions=(deletion(role, root),), dry_run=True))
        role.delete_job_id = job.id
        action_id = records[0].id
        approve_action(db, action_id)
        if stale == "restored":
            role.enabled = True
        if stale == "gid":
            role.managed_gid = 1500
        if stale == "job":
            role.delete_job_id = "replacement"
    with factory() as db:
        bind_worker(db, root)
        worker = WorkerApplyService(db, executor=executor, managed_roots=(root,), real_execution_enabled=True,
            execution_policy=ExecutionPolicy(ExecutionPolicyMode.RESTRICTED_CAPABILITIES,
                                             frozenset({ExecutionCapability.GROUP_DELETE})))
        worker.apply.host_root = HostRoot(root)
        result = worker.apply_job_action(action_id)
        expected = int(stale == "none")
        assert result.applied_count == executor.deletions == expected
        assert (RoleRepository(db).get(identifier) is None) == bool(expected)


def test_group_removal_verified_and_idempotent() -> None:
    executor = LocalGroups()
    for _ in range(2):
        retire_group(executor, "sftp_invoices", 1248, root=HostRoot("/sftp/a"))
    assert executor.deletions == 1


@pytest.mark.parametrize("case", ["primary", "member", "duplicate", "changed", "legacy", "system", "reused"])
def test_group_identity_protection(case: str) -> None:
    executor = LocalGroups()
    if case == "primary":
        executor.passwd += "alice:x:1200:1248::/:/bin/false\n"
    if case == "member":
        executor.entry = "sftp_invoices:x:1248:alice\n"
    if case in {"duplicate", "reused"}:
        executor.other += "other:x:1248:\n"
    if case == "reused":
        executor.entry = ""
    if case == "system":
        executor.entry = "sftp_invoices:x:999:\n"
    with pytest.raises(ValueError):
        retire_group(executor, "sftp_invoices", {"legacy": None, "changed": 1200, "system": 999}.get(case, 1248), root=HostRoot("/sftp/a"))
    assert executor.deletions == 0


def test_delete_group_requires_exact_action_and_command() -> None:
    with pytest.raises(ValueError):
        validate_delete(PlannedAction(ActionKind.DELETE_GROUP, "unsafe", {"group": "root"}), ("/srv/a",))
    executor = RealCommandExecutor(enable_real_execution=True, allowed_commands=frozenset({"groupdel"}))
    for command in (("groupdel", "--force", "sftp_fake"), ("groupdel", "--", "invalid/test")):
        with pytest.raises(CommandNotAllowedError):
            executor.run(command)


def test_missing_or_foreign_receipt_blocks_retry(receipts: dict[int, str]) -> None:
    executor = LocalGroups()
    executor.entry = ""
    with pytest.raises(ValueError):
        retire_group(executor, "sftp_invoices", 1248, root=HostRoot("/sftp/a"))
    receipts[1248] = HostRoot("/sftp/b").group + ":sftp_invoices"
    executor.entry = "sftp_invoices:x:1248:\n"
    with pytest.raises(ValueError):
        retire_group(executor, "sftp_invoices", 1248, root=HostRoot("/sftp/a"))
    assert executor.deletions == 0


def test_allocator_exclusions_and_exhaustion(monkeypatch: pytest.MonkeyPatch) -> None:
    from sftp_access_manager.linux import gid_reservations as ids
    executor = LocalGroups()
    executor.entry = ""
    executor.passwd += "alice:x:1020:1000::/:/bin/sh\n"
    monkeypatch.setattr(ids, "protected_text", lambda _: "GID_MIN 1000\nGID_MAX 1004")
    monkeypatch.setattr(ids, "reservations", lambda: {1001: "retired"})
    monkeypatch.setattr(ids, "available", lambda _, gid: gid != 1003)
    assert ids.allocate(executor, {1002}) == 1004
    with pytest.raises(ValueError):
        ids.allocate(executor, {1002, 1004})


def test_retired_ids_cross_root_without_exposing_roles(factory: sessionmaker[Session]) -> None:
    with factory.begin() as db:
        bind_worker(db, "/sftp/a")
        db.add(Role(name="old", linux_group="sftp_old", enabled=False, retired=True, managed_gid=1201))
    with factory.begin() as db:
        bind_worker(db, "/sftp/b")
        assert RoleRepository(db).reserved_gids() == {1201}
        assert RoleRepository(db).get_by_group("sftp_old") is None


@pytest.mark.parametrize("data", ['{}', '[[999,"sftpm-a:sftp_old"]]', '[[1000,"bad"]]',
                                  '[[1000,"sftpm-a:sftp_old"],[1000,"sftpm-b:sftp_new"]]'])
def test_invalid_reservations_fail_closed(data: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from sftp_access_manager.linux import gid_reservations as ids
    monkeypatch.setattr(ids, "protected_path", Mock(return_value=Mock(st_gid=0, st_mode=0o600)))
    monkeypatch.setattr(ids, "protected_text", Mock(return_value=data))
    with pytest.raises(ValueError):
        ids.reservations()


def test_reservation_replay_and_conflict(monkeypatch: pytest.MonkeyPatch) -> None:
    from sftp_access_manager.linux import gid_reservations as ids
    read = Mock(return_value="[]")

    def save(path: str, text: str, *, mode: int) -> None:
        assert path == ids.PATH and mode == 0o600
        read.return_value = text

    monkeypatch.setattr(ids, "protected_path", Mock(return_value=Mock(st_gid=0, st_mode=0o600)))
    monkeypatch.setattr(ids, "protected_text", read)
    monkeypatch.setattr(ids, "atomic_write_text_file", save)
    executor = LocalGroups()
    for _ in range(2):
        ids.reserve(executor, HostRoot("/sftp/a"), "sftp_invoices", 1248)
    with pytest.raises(ValueError):
        ids.reserve(executor, HostRoot("/sftp/b"), "sftp_invoices", 1248)
    assert ids.reservations() == {1248: HostRoot("/sftp/a").group + ":sftp_invoices"}
