"""Unit tests for worker-facing controlled apply orchestration."""

from __future__ import annotations

from collections.abc import Iterator, Sequence

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.audit.event_store import AuditEventStore
from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.core.apply import ApplyService, ApplyStatus
from sftp_access_manager.core.execution_policy import ExecutionCapability, ExecutionPolicy, ExecutionPolicyMode
from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import AuditEventRepository, JobActionRepository, JobRepository
from sftp_access_manager.linux.executor import CommandResult
from sftp_access_manager.worker.apply import WorkerApplyService


class WorkerFakeExecutor:
    """Fake real-enabled executor for worker apply tests."""

    enable_real_execution = True

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        return CommandResult(args=command, returncode=0, stdout="", stderr="", dry_run=False)


class DryWorkerFakeExecutor(WorkerFakeExecutor):
    """Fake disabled executor for worker refusal tests."""

    enable_real_execution = False


@pytest.fixture()
def session() -> Iterator[Session]:
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with session_factory() as session:
        yield session
    engine.dispose()


def create_job(session: Session) -> str:
    return JobRepository(session).create(kind="controlled_apply", dry_run=False).id


def create_group_action(group_name: str) -> PlannedAction:
    return PlannedAction(
        kind=ActionKind.CREATE_GROUP,
        description=f"Create Linux group {group_name}",
        parameters={"group": group_name},
    )


def create_directory_action(path: str) -> PlannedAction:
    return PlannedAction(
        kind=ActionKind.CREATE_DIRECTORY,
        description=f"Create directory {path}",
        parameters={"path": path},
    )


def create_user_action(username: str = "alice") -> PlannedAction:
    return PlannedAction(
        kind=ActionKind.CREATE_USER,
        description=f"Create Linux user {username}",
        parameters={"username": username},
    )


def persist_actions(session: Session, job_id: str, actions: tuple[PlannedAction, ...]):
    service = ApplyService(executor=WorkerFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)
    return service.create_persistent_actions(
        job_id=job_id,
        plan=ActionPlan(actions=actions, dry_run=True),
        repository=JobActionRepository(session),
    )


def independent_fixture(session: Session, action_id: str) -> None:
    from sqlalchemy import select
    from sftp_access_manager.core.review_authority import attest, stamp_submission
    from sftp_access_manager.database.models import DbPrincipalType, Job, Principal
    from sftp_access_manager.database.repositories import PrincipalRepository
    from sftp_access_manager.identity.provisioning import delegate

    owner = session.scalars(select(Principal).where(Principal.principal_type == DbPrincipalType.SUPERUSER)).one()
    people = PrincipalRepository(session)
    for name in ("submitter", "admin"):
        if not people.get_by_username(name):
            person = people.create(username=name, principal_type=DbPrincipalType.ADMINISTRATIVE_USER)
            delegate(session, owner, person, [session.info["root_id"]])
    action = JobActionRepository(session).get(action_id)
    assert action
    job = session.get(Job, action.job_id)
    requester, reviewer = people.get_by_username("submitter"), people.get_by_username("admin")
    assert job and requester and reviewer
    stamp_submission(session, job, requester)
    attest(session, job, [action], reviewer)


def approve_action(session: Session, action_id: str) -> None:
    if session.info.get("root_id"):
        independent_fixture(session, action_id)
    repository = JobActionRepository(session)
    action = repository.get(action_id)
    assert action is not None
    service = ApplyService(
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=AuditLogger(AuditEventStore(AuditEventRepository(session))),
    )
    service.approve_persistent_action(action, repository=repository, approved_by="admin")


def test_worker_applies_only_approved_pending_actions(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    calls: list[str] = []

    def fake_group(group_name: str, **kwargs: object) -> str:
        calls.append(group_name)
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", fake_group)
    job_id = create_job(session)
    approved, unapproved = persist_actions(
        session,
        job_id,
        (create_group_action("sftp_approved"), create_group_action("sftp_unapproved")),
    )
    approve_action(session, approved.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    ).apply_approved_job_actions(job_id)

    assert calls == ["sftp_approved"]
    assert summary.total_actions == 2
    assert summary.applied_count == 1
    assert summary.skipped_count == 1
    assert summary.refused_count == 0
    assert unapproved.apply_status == ApplyStatus.PENDING.value


def test_worker_applies_approved_authorized_keys_sync(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls: list[tuple[object, ...]] = []

    def fake_authorized_keys(*args: object, **kwargs: object) -> str:
        calls.append(args)
        assert kwargs["executor"].enable_real_execution is True
        assert kwargs["actor"] == "worker"
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_authorized_keys", fake_authorized_keys)
    job_id = create_job(session)
    (action,) = persist_actions(
        session,
        job_id,
        (
            PlannedAction(
                kind=ActionKind.SYNC_AUTHORIZED_KEYS,
                description="Sync authorized keys",
                parameters={
                    "target_user": "alice",
                    "target_path": "managed-account://alice/authorized_keys",
                    "desired_keys": [{"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEworkerkeymaterial123456"}],
                },
            ),
        ),
    )
    approve_action(session, action.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    ).apply_approved_job_actions(job_id)

    assert summary.applied_count == 1
    assert summary.refused_count == 0
    assert action.apply_status == ApplyStatus.APPLIED.value
    assert calls == [("alice", ({"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEworkerkeymaterial123456"},))]


def test_worker_skips_unapproved_authorized_keys_sync(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls = 0

    def fake_authorized_keys(*args: object, **kwargs: object) -> str:
        nonlocal calls
        calls += 1
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_authorized_keys", fake_authorized_keys)
    job_id = create_job(session)
    (action,) = persist_actions(
        session,
        job_id,
        (
            PlannedAction(
                kind=ActionKind.SYNC_AUTHORIZED_KEYS,
                description="Sync authorized keys",
                parameters={
                    "target_user": "alice",
                    "target_path": "managed-account://alice/authorized_keys",
                    "desired_keys": [{"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEskippedkeymaterial123456"}],
                },
            ),
        ),
    )
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    ).apply_approved_job_actions(job_id)

    assert calls == 0
    assert summary.skipped_count == 1
    assert action.apply_status == ApplyStatus.PENDING.value


def test_worker_authorized_keys_capability_policy_refusal_blocks_apply(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls = 0

    def fake_authorized_keys(*args: object, **kwargs: object) -> str:
        nonlocal calls
        calls += 1
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_authorized_keys", fake_authorized_keys)
    job_id = create_job(session)
    (action,) = persist_actions(
        session,
        job_id,
        (
            PlannedAction(
                kind=ActionKind.SYNC_AUTHORIZED_KEYS,
                description="Sync authorized keys",
                parameters={
                    "target_user": "alice",
                    "target_path": "managed-account://alice/authorized_keys",
                    "desired_keys": [{"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdeniedkeymaterial123456"}],
                },
            ),
        ),
    )
    approve_action(session, action.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        execution_policy=ExecutionPolicy(
            mode=ExecutionPolicyMode.RESTRICTED_CAPABILITIES,
            allowed_capabilities=frozenset({ExecutionCapability.GROUP_CREATE}),
        ),
    ).apply_approved_job_actions(job_id)

    assert calls == 0
    assert summary.refused_count == 1
    assert summary.per_action_results[0].error == "capability is not allowed: authorized_keys_sync"


def test_worker_applies_approved_authorized_key_removal(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls: list[tuple[object, ...]] = []

    def fake_remove_authorized_key(*args: object, **kwargs: object) -> str:
        calls.append(args)
        assert kwargs["executor"].enable_real_execution is True
        assert kwargs["actor"] == "worker"
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.remove_authorized_key", fake_remove_authorized_key)
    job_id = create_job(session)
    (action,) = persist_actions(
        session,
        job_id,
        (
            PlannedAction(
                kind=ActionKind.REMOVE_AUTHORIZED_KEY,
                description="Remove authorized key",
                parameters={
                    "target_user": "alice",
                    "target_path": "managed-account://alice/authorized_keys",
                    "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEworkerremoveauthkey123",
                },
                destructive=True,
                requires_approval=True,
            ),
        ),
    )
    approve_action(session, action.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    ).apply_approved_job_actions(job_id)

    assert summary.applied_count == 1
    assert summary.refused_count == 0
    assert action.apply_status == ApplyStatus.APPLIED.value
    assert calls == [("alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEworkerremoveauthkey123")]


def test_worker_authorized_key_removal_capability_policy_refusal_blocks_apply(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls = 0

    def fake_remove_authorized_key(*args: object, **kwargs: object) -> str:
        nonlocal calls
        calls += 1
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.remove_authorized_key", fake_remove_authorized_key)
    job_id = create_job(session)
    (action,) = persist_actions(
        session,
        job_id,
        (
            PlannedAction(
                kind=ActionKind.REMOVE_AUTHORIZED_KEY,
                description="Remove authorized key",
                parameters={
                    "target_user": "alice",
                    "target_path": "managed-account://alice/authorized_keys",
                    "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdeniedremoveauthkey123",
                },
                destructive=True,
                requires_approval=True,
            ),
        ),
    )
    approve_action(session, action.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        execution_policy=ExecutionPolicy(
            mode=ExecutionPolicyMode.RESTRICTED_CAPABILITIES,
            allowed_capabilities=frozenset({ExecutionCapability.AUTHORIZED_KEYS_SYNC}),
        ),
    ).apply_approved_job_actions(job_id)

    assert calls == 0
    assert summary.refused_count == 1
    assert summary.per_action_results[0].error == "capability is not allowed: authorized_keys_remove"


def test_worker_applies_approved_create_user_action(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    calls: list[tuple[str, dict[str, object]]] = []

    def fake_user(username: str, **kwargs: object) -> str:
        calls.append((username, kwargs))
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_user", fake_user)
    job_id = create_job(session)
    (action,) = persist_actions(session, job_id, (create_user_action(),))
    approve_action(session, action.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    ).apply_approved_job_actions(job_id)

    assert summary.applied_count == 1
    assert action.apply_status == ApplyStatus.APPLIED.value
    assert action.resource_scope == "/sftp"
    assert len(calls) == 1
    assert calls[0][0] == "alice"
    kwargs = calls[0][1]
    assert kwargs["executor"].enable_real_execution is True
    assert kwargs["actor"] == "worker"
    assert "audit" in kwargs
    assert "shell" not in kwargs
    assert "home" not in kwargs
    assert "create_home" not in kwargs
    assert "password" not in kwargs


def test_worker_create_user_capability_policy_refusal_blocks_apply(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls = 0

    def fake_user(*args: object, **kwargs: object) -> str:
        nonlocal calls
        calls += 1
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_user", fake_user)
    job_id = create_job(session)
    (action,) = persist_actions(session, job_id, (create_user_action(),))
    approve_action(session, action.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        execution_policy=ExecutionPolicy(
            mode=ExecutionPolicyMode.RESTRICTED_CAPABILITIES,
            allowed_capabilities=frozenset({ExecutionCapability.GROUP_CREATE}),
        ),
    ).apply_approved_job_actions(job_id)

    assert calls == 0
    assert summary.refused_count == 1
    assert summary.per_action_results[0].error == "capability is not allowed: user_create"


def test_worker_create_user_hash_tampering_prevents_apply(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls = 0

    def fake_user(*args: object, **kwargs: object) -> str:
        nonlocal calls
        calls += 1
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_user", fake_user)
    job_id = create_job(session)
    (action,) = persist_actions(session, job_id, (create_user_action(),))
    approve_action(session, action.id)
    action.action = {**action.action, "parameters": {"username": "bob"}}
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    ).apply_approved_job_actions(job_id)

    assert calls == 0
    assert summary.refused_count == 1
    assert summary.per_action_results[0].error == "approval hash does not match planned action"


def test_worker_skips_unapproved_create_user_action(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    calls = 0

    def fake_user(*args: object, **kwargs: object) -> str:
        nonlocal calls
        calls += 1
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_user", fake_user)
    job_id = create_job(session)
    (action,) = persist_actions(session, job_id, (create_user_action(),))
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    ).apply_approved_job_actions(job_id)

    assert calls == 0
    assert summary.skipped_count == 1
    assert action.apply_status == ApplyStatus.PENDING.value


def test_worker_does_not_rerun_already_applied_action(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    calls = 0

    def fake_group(*args: object, **kwargs: object) -> str:
        nonlocal calls
        calls += 1
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", fake_group)
    job_id = create_job(session)
    (action,) = persist_actions(session, job_id, (create_group_action("sftp_once"),))
    approve_action(session, action.id)
    worker = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    )
    worker.apply_approved_job_actions(job_id)

    summary = worker.apply_approved_job_actions(job_id)

    assert calls == 1
    assert summary.skipped_count == 1
    assert action.execution_attempts == 1


def test_worker_stops_on_failure_by_default(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    calls: list[str] = []

    def fake_group(group_name: str, **kwargs: object) -> str:
        calls.append(group_name)
        if group_name == "sftp_first":
            raise RuntimeError("permission denied")
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", fake_group)
    job_id = create_job(session)
    first, second = persist_actions(
        session,
        job_id,
        (create_group_action("sftp_first"), create_group_action("sftp_second")),
    )
    approve_action(session, first.id)
    approve_action(session, second.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    ).apply_approved_job_actions(job_id)

    assert calls == ["sftp_first"]
    assert summary.stopped is True
    assert summary.failed_count == 1
    assert summary.total_actions == 2
    assert second.apply_status == ApplyStatus.APPROVED.value


def test_worker_continue_on_failure_applies_subsequent_actions(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls: list[str] = []

    def fake_group(group_name: str, **kwargs: object) -> str:
        calls.append(group_name)
        if group_name == "sftp_first":
            raise RuntimeError("permission denied")
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", fake_group)
    job_id = create_job(session)
    first, second = persist_actions(
        session,
        job_id,
        (create_group_action("sftp_first"), create_group_action("sftp_second")),
    )
    approve_action(session, first.id)
    approve_action(session, second.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    ).apply_approved_job_actions(job_id, continue_on_failure=True)

    assert calls == ["sftp_first", "sftp_second"]
    assert summary.stopped is False
    assert summary.failed_count == 1
    assert summary.applied_count == 1
    assert second.apply_status == ApplyStatus.APPLIED.value


def test_worker_real_execution_disabled_refuses_apply(session: Session) -> None:
    job_id = create_job(session)
    (action,) = persist_actions(session, job_id, (create_group_action("sftp_disabled"),))
    approve_action(session, action.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=DryWorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=False,
    ).apply_approved_job_actions(job_id)

    assert summary.refused_count == 1
    assert summary.per_action_results[0].error == "real execution is disabled"
    assert action.execution_attempts == 0


def test_worker_execution_policy_refusal_blocks_apply(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls = 0

    def fake_group(*args: object, **kwargs: object) -> str:
        nonlocal calls
        calls += 1
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", fake_group)
    job_id = create_job(session)
    (action,) = persist_actions(session, job_id, (create_group_action("sftp_policy_denied"),))
    approve_action(session, action.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        execution_policy=ExecutionPolicy(mode=ExecutionPolicyMode.DRY_RUN_ONLY),
    ).apply_approved_job_actions(job_id)

    assert calls == 0
    assert summary.refused_count == 1
    assert summary.per_action_results[0].error == "execution policy is dry-run only"
    events = AuditEventRepository(session).list()
    assert "apply_policy_decision" in [event.action for event in events]


def test_worker_apply_job_action_entrypoint(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_directory", lambda *args, **kwargs: "applied")
    job_id = create_job(session)
    (action,) = persist_actions(session, job_id, (create_directory_action("/sftp/customer-a/inbound"),))
    approve_action(session, action.id)
    session.commit()

    summary = WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    ).apply_job_action(action.id)

    assert summary.job_id == job_id
    assert summary.total_actions == 1
    assert summary.applied_count == 1


def test_worker_apply_emits_job_audit_events(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", lambda *args, **kwargs: "applied")
    job_id = create_job(session)
    (action,) = persist_actions(session, job_id, (create_group_action("sftp_audit"),))
    approve_action(session, action.id)
    session.commit()

    WorkerApplyService(
        session,
        executor=WorkerFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
    ).apply_approved_job_actions(job_id)

    events = AuditEventRepository(session).list_for_target(target_type="job", target_id=job_id)
    assert [event.action for event in events][-2:] == [
        "worker_apply_job_started",
        "worker_apply_job_completed",
    ]
