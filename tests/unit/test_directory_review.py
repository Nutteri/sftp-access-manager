"""Regression checks for the reviewed directory boundary."""
from contextlib import nullcontext
from dataclasses import replace
from unittest.mock import Mock, patch

import pytest
from sqlalchemy.orm import Session

from sftp_access_manager.core import directory_review as review
from sftp_access_manager.core.apply import deserialize_planned_action, planned_action_hash, serialize_planned_action
from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.database.models import Folder, JobAction
from sftp_access_manager.linux import executor as linux
from sftp_access_manager.worker.runtime_policy import Cap, ScopedWorkerExecutor

ROOT = "/srv/sftp/a"
PATH = ROOT + "/data/parent/child"
ORIGINAL = "a" * 64
OTHER = "b" * 64
ACL = PlannedAction(ActionKind.SET_ACL, "Change access", {"path": PATH})


@pytest.fixture
def db() -> Mock:
    session = Mock(spec=Session)
    session.info = {"root_path": ROOT, "root_id": "root"}
    session.scalar.return_value = Folder(id="folder", path=PATH, enabled=True, retired=False,
                                         directory_identity=ORIGINAL)
    return session


@pytest.fixture
def worker() -> ScopedWorkerExecutor:
    return ScopedWorkerExecutor(ROOT, frozenset({Cap.ACL_MODIFY_ACCESS}), managed_host=True)


@pytest.fixture
def record() -> JobAction:
    return JobAction(managed_root=ROOT, job_id="job", approved=True)


def plan(db: Mock, action: PlannedAction, digest: str, missing: int = 0) -> PlannedAction:
    pin = linux.DirectoryPin(ROOT, PATH, 11, digest, missing)
    with patch.object(review, "confined_execution", return_value=True), patch.object(
            review, "directory_walk", return_value=nullcontext(pin)):
        return review.prepare(db, ROOT, action, after_create=bool(missing))


@pytest.mark.parametrize("kind", sorted(review.BOUND - review.CREATE))
def test_changed_or_unbound_directory_cannot_receive_an_acl(
        db: Mock, worker: ScopedWorkerExecutor, record: JobAction, kind: ActionKind) -> None:
    action = replace(ACL, kind=kind)
    valid = plan(db, action, ORIGINAL)
    assert deserialize_planned_action(serialize_planned_action(valid)) == valid
    assert planned_action_hash(valid) != planned_action_hash(action)
    changed = plan(db, action, OTHER)
    assert planned_action_hash(changed) != planned_action_hash(valid)
    for stale in (action, changed):
        with pytest.raises(ValueError, match="identity"), review.execution(db, record, stale, worker, False):
            pytest.fail("unbound write")
    db.scalar.return_value.directory_identity = OTHER
    with pytest.raises(ValueError, match="binding"), review.execution(db, record, valid, worker, True):
        pytest.fail("stale expiry")


def test_only_the_approved_creation_can_supply_the_missing_identity(
        db: Mock, worker: ScopedWorkerExecutor, record: JobAction) -> None:
    folder = db.scalar.return_value
    folder.directory_identity = None
    create = plan(db, replace(ACL, kind=ActionKind.CREATE_DIRECTORY), ORIGINAL, 1)
    dependent = plan(db, ACL, ORIGINAL, 1)
    with patch.object(review, "verify_data"), patch.object(review, "reviewed_directory",
            side_effect=lambda *args: nullcontext(linux.DirectoryPin(ROOT, PATH, 12, OTHER, 0))) as guard:
        with review.execution(db, record, create, worker, False):
            assert folder.directory_identity is None
        assert folder.directory_identity == OTHER
        with review.execution(db, record, dependent, worker, False):
            assert guard.call_args.args[3] == OTHER
        record.job_id = "other"
        with pytest.raises(ValueError, match="creation result"), review.execution(db, record, dependent, worker, False):
            pytest.fail("cross-job adoption")


def test_unverified_write_requires_independent_confirmation(
        db: Mock, worker: ScopedWorkerExecutor, record: JobAction) -> None:
    action = plan(db, ACL, ORIGINAL)
    with patch.object(review, "verify_data"), patch.object(review, "reviewed_directory", return_value=nullcontext()):
        with pytest.raises(ValueError, match="uncertain"), review.execution(db, record, action, worker, False):
            worker.directory_write_started = True
            raise OSError("read-back unavailable")
    assert db.scalar.return_value.directory_uncertain
    with pytest.raises(ValueError, match="binding"), review.execution(db, record, action, worker, False):
        pytest.fail("ambiguous retry")
    confirm = plan(db, replace(ACL, kind=ActionKind.CREATE_DIRECTORY), OTHER)
    db.get.return_value = None
    with pytest.raises(ValueError, match="independent"), review.execution(db, record, confirm, worker, False):
        pytest.fail("implicit adoption")


@pytest.mark.parametrize("args", [("getfacl", "--absolute-names"), ("setfacl", "-m", "g:team:rwx"),
                                  ("setfacl", "-d", "-m", "g:team:rwx"), ("setfacl", "-n", "-x", "g:team"),
                                  ("setfacl", "-n", "-d", "-x", "g:team")])
def test_only_the_pinned_descriptor_reaches_the_tool(args: tuple[str, ...]) -> None:
    real = linux.RealCommandExecutor(enable_real_execution=True, allowed_commands=linux.ACL_COMMAND_ALLOWLIST)
    pin = Mock(fd=11, path=PATH)
    real._directory = pin
    with patch.object(linux.subprocess, "run") as run:
        run.return_value = linux.subprocess.CompletedProcess([], 0, "# file: /proc/self/fd/11", "")
        result = real.run((*args, PATH))
        assert run.call_args.args[0] == [*args, "/proc/self/fd/11"]
        assert run.call_args.kwargs["pass_fds"] == (11,)
        assert not run.call_args.kwargs["shell"]
        assert result.stdout == "# file: " + PATH
        assert pin.check.call_count == 2
        pin.check.side_effect = ValueError("directory changed")
        with pytest.raises(ValueError):
            real.run((*args, PATH))
        run.assert_called_once()


def test_concurrent_identity_change_during_dispatch_never_reports_success() -> None:
    """A controlled observation change after dispatch must invalidate the result."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    started, changed = Event(), Event()
    real = linux.RealCommandExecutor(enable_real_execution=True, allowed_commands=linux.ACL_COMMAND_ALLOWLIST)
    pin = linux.DirectoryPin(ROOT, PATH, 11, ORIGINAL, 0)
    replacement = replace(pin, digest=OTHER, fd=12)
    real._directory = pin

    def snapshot(root: str, path: str) -> nullcontext[linux.DirectoryPin]:
        assert (root, path) == (ROOT, PATH)
        return nullcontext(replacement if changed.is_set() else pin)

    def simulate(argv: list[str], **kwargs: object) -> linux.subprocess.CompletedProcess[str]:
        assert argv[-1] == "/proc/self/fd/11" and kwargs["pass_fds"] == (11,)
        started.set()
        assert changed.wait(5)
        return linux.subprocess.CompletedProcess(argv, 0, "", "")

    with patch.object(linux, "directory_walk", side_effect=snapshot), patch.object(
            linux.os, "fstat", return_value=Mock(st_ino=11, st_dev=42)), patch.object(
            linux.subprocess, "run", side_effect=simulate) as dispatch, ThreadPoolExecutor(1) as pool:
        future = pool.submit(real.run, ("setfacl", "-m", "g:team:rwx", PATH))
        assert started.wait(5)
        changed.set()
        with pytest.raises(ValueError, match="identity changed"):
            future.result(timeout=5)
        dispatch.assert_called_once()
        assert real.directory_write_started


def test_unavailable_protection_still_allows_inventory_but_blocks_execution(
        db: Mock, worker: ScopedWorkerExecutor, record: JobAction) -> None:
    with patch.object(review, "confined_execution", return_value=True), patch.object(
            review, "directory_walk", side_effect=OSError("unsupported storage")):
        assert review.observation(ROOT, db.scalar.return_value) == "protection unavailable"
        action = review.prepare(db, ROOT, ACL)
        with pytest.raises(ValueError, match="unsafe"), review.execution(db, record, action, worker, False):
            pytest.fail("unavailable protection")


def test_confirming_a_replacement_requires_exact_evidence_and_explicit_review(
        db: Mock, worker: ScopedWorkerExecutor, record: JobAction) -> None:
    create = replace(ACL, kind=ActionKind.CREATE_DIRECTORY)
    confirm = plan(db, create, OTHER)
    with pytest.raises(ValueError, match="changed"):
        plan(db, confirm, ORIGINAL)
    db.get.return_value = Mock(payload={"workflow": "finding_repair"})
    with pytest.raises(ValueError, match="Explicit"), review.execution(db, record, confirm, worker, True):
        pytest.fail("automated adoption")
    with patch.object(review, "verify_data"), patch.object(review, "reviewed_directory",
            return_value=nullcontext(linux.DirectoryPin(ROOT, PATH, 11, OTHER, 0))):
        with review.execution(db, record, confirm, worker, False):
            assert db.scalar.return_value.directory_identity == ORIGINAL
        assert db.scalar.return_value.directory_identity == OTHER
        assert db.scalar.return_value.directory_creator is None
