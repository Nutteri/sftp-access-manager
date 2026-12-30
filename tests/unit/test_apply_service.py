"""Approval and controlled execution tests."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from unittest.mock import Mock, patch

from sftp_access_manager.api.app import JOB_CREATE, RECONCILE_PLAN_READ, scoped_reconcile_plan

from sftp_access_manager.core.drift import unexpected_acl_item
from sftp_access_manager.database.repositories import FolderRepository, PermissionGrantRepository, RoleRepository
from sftp_access_manager.linux.inventory import PosixAclEntry
from sftp_access_manager.worker.apply import WorkerApplyService

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.audit.event_store import AuditEventStore
from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.core.apply import (
    ApplyRefusedError,
    ApplyService,
    ApplyStatus,
    approval_for_action,
    canonical_action_kind,
    deserialize_planned_action,
    planned_action_hash,
    serialize_planned_action,
)
from sftp_access_manager.core.execution_policy import (
    ExecutionCapability,
    ExecutionPolicy,
    ExecutionPolicyMode,
    capability_for_action_kind,
)
from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import AuditEventRepository, JobActionRepository, JobRepository
from sftp_access_manager.linux.executor import CommandResult


class ApplyFakeExecutor:
    """Fake real-enabled executor for apply service tests."""

    enable_real_execution = True

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        return CommandResult(args=command, returncode=0, stdout="", stderr="", dry_run=False)


class DryApplyFakeExecutor(ApplyFakeExecutor):
    """Fake dry-run executor for apply refusal tests."""

    enable_real_execution = False


@pytest.fixture()
def session() -> Session:
    """Create an isolated in-memory database session."""
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    db_session = factory()
    try:
        yield db_session
    finally:
        db_session.close()
        engine.dispose()


def audit_logger(session: Session) -> AuditLogger:
    """Build an audit logger for tests."""
    return AuditLogger(AuditEventStore(AuditEventRepository(session)))


def job_action_repository(session: Session) -> JobActionRepository:
    """Build a job action repository for tests."""
    return JobActionRepository(session)


def create_job_id(session: Session) -> str:
    """Create a durable job and return its ID."""
    return JobRepository(session).create(kind="controlled_apply", dry_run=False).id


def create_group_action(group: str = "sftp_customer_a_upload") -> PlannedAction:
    """Return a supported planned action."""
    return PlannedAction(
        kind=ActionKind.CREATE_GROUP,
        description=f"Create group {group}",
        parameters={"group": group},
    )


def test_action_hash_is_deterministic() -> None:
    action = PlannedAction(
        kind=ActionKind.SET_ACL,
        description="Set ACL",
        parameters={"permissions": "rwx", "path": "/sftp/a", "target": "sftp_upload", "target_type": "group"},
    )

    assert planned_action_hash(action) == planned_action_hash(action)
    assert planned_action_hash(action) != planned_action_hash(
        PlannedAction(
            kind=ActionKind.SET_ACL,
            description="Different non-identity description",
            parameters={"target_type": "group", "target": "sftp_upload", "path": "/sftp/a", "permissions": "rwx"},
        )
    )


def test_action_hash_changes_when_parameters_change() -> None:
    first = create_group_action("sftp_first")
    second = create_group_action("sftp_second")

    assert planned_action_hash(first) != planned_action_hash(second)


def test_action_hash_uses_exact_serialized_planned_action() -> None:
    action = PlannedAction(
        kind=ActionKind.SET_DEFAULT_ACL,
        description="Set default ACL",
        parameters={
            "path": "/sftp/customer-a/inbound",
            "target_type": "group",
            "target": "sftp_customer_a_upload",
            "permissions": "rwx",
        },
    )

    serialized = serialize_planned_action(action)
    reconstructed = deserialize_planned_action(serialized)

    assert planned_action_hash(action) == planned_action_hash(reconstructed)
    serialized["description"] = "tampered"
    assert planned_action_hash(action) != planned_action_hash(deserialize_planned_action(serialized))


@pytest.mark.parametrize(
    ("action_kind", "capability"),
    [
        (ActionKind.CREATE_DIRECTORY, ExecutionCapability.FILESYSTEM_CREATE_DIRECTORY),
        (ActionKind.CREATE_GROUP, ExecutionCapability.GROUP_CREATE),
        (ActionKind.ADD_GROUP_MEMBERSHIP, ExecutionCapability.GROUP_MEMBERSHIP_MODIFY),
        (ActionKind.REMOVE_USER_FROM_GROUP, ExecutionCapability.GROUP_MEMBERSHIP_REMOVE),
        (ActionKind.CREATE_USER, ExecutionCapability.USER_CREATE),
        (ActionKind.SET_ACL, ExecutionCapability.ACL_MODIFY_ACCESS),
        (ActionKind.SET_DEFAULT_ACL, ExecutionCapability.ACL_MODIFY_DEFAULT),
        (ActionKind.SYNC_AUTHORIZED_KEYS, ExecutionCapability.AUTHORIZED_KEYS_SYNC),
        (ActionKind.REMOVE_AUTHORIZED_KEY, ExecutionCapability.AUTHORIZED_KEYS_REMOVE),
        (ActionKind.RELOAD_SSHD, ExecutionCapability.SSHD_CONFIG_MODIFY),
        (ActionKind.SET_SELINUX_CONTEXT, ExecutionCapability.SELINUX_MODIFY),
    ],
)
def test_action_kind_to_execution_capability_mapping(
    action_kind: ActionKind,
    capability: ExecutionCapability,
) -> None:
    assert capability_for_action_kind(action_kind) is capability


def test_approval_records_approver_reason_and_hash(session: Session) -> None:
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    action = create_group_action()

    approval = service.approve_action(action, approved_by="admin", approval_reason="ticket-123")

    assert approval.approved is True
    assert approval.approved_by == "admin"
    assert approval.approval_reason == "ticket-123"
    assert approval.action_hash == planned_action_hash(action)
    events = AuditEventRepository(session).list()
    assert [event.action for event in events] == ["apply_approval_recorded"]


def test_apply_refused_without_approval(session: Session) -> None:
    action = create_group_action()
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    approval = approval_for_action(action, approved_by="admin")
    approval = type(approval)(action_hash=approval.action_hash)

    with pytest.raises(ApplyRefusedError, match="not approved"):
        service.apply_action(action, approval, actor="worker")

    assert AuditEventRepository(session).list()[-1].action == "apply_refused"


def test_apply_refused_when_hash_mismatch(session: Session) -> None:
    original = create_group_action("sftp_first")
    modified = create_group_action("sftp_second")
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    approval = approval_for_action(original, approved_by="admin")

    with pytest.raises(ApplyRefusedError, match="hash"):
        service.apply_action(modified, approval, actor="worker")

    assert AuditEventRepository(session).list()[-1].details == {
        "reason": "approval hash does not match planned action"
    }


def test_apply_refused_when_real_execution_disabled(session: Session) -> None:
    action = create_group_action()
    service = ApplyService(
        executor=DryApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=False,
        audit=audit_logger(session),
    )
    approval = approval_for_action(action, approved_by="admin")

    with pytest.raises(ApplyRefusedError, match="real execution is disabled"):
        service.apply_action(action, approval, actor="worker")


def test_sync_authorized_keys_capability_policy_denial_blocks_execution(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls = 0

    def fake_authorized_keys(*args: object, **kwargs: object) -> str:
        nonlocal calls
        calls += 1
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_authorized_keys", fake_authorized_keys)
    action = PlannedAction(
        kind=ActionKind.SYNC_AUTHORIZED_KEYS,
        description="Sync authorized_keys",
        parameters={
            "target_user": "alice",
            "target_path": "managed-account://alice/authorized_keys",
            "desired_keys": [{"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEapplykeymaterial123456"}],
        },
    )
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
        execution_policy=ExecutionPolicy(
            mode=ExecutionPolicyMode.RESTRICTED_CAPABILITIES,
            allowed_capabilities=frozenset({ExecutionCapability.GROUP_CREATE}),
        ),
    )
    approval = approval_for_action(action, approved_by="admin")

    with pytest.raises(ApplyRefusedError, match="authorized_keys_sync"):
        service.apply_action(action, approval, actor="worker")

    assert calls == 0


def test_capability_refusal_blocks_primitive_execution(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls = 0

    def fake_group(*args: object, **kwargs: object) -> object:
        nonlocal calls
        calls += 1
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", fake_group)
    action = create_group_action()
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
        execution_policy=ExecutionPolicy(mode=ExecutionPolicyMode.DRY_RUN_ONLY),
    )
    approval = approval_for_action(action, approved_by="admin")

    with pytest.raises(ApplyRefusedError, match="dry-run only"):
        service.apply_action(action, approval, actor="worker")

    assert calls == 0
    events = AuditEventRepository(session).list()
    assert [event.action for event in events] == ["apply_policy_decision", "apply_refused"]
    assert events[0].metadata_json["required_capability"] == "group_create"
    assert events[0].metadata_json["policy_decision"] == "denied"
    assert events[1].metadata_json["required_capability"] == "group_create"
    assert events[1].metadata_json["policy_decision"] == "denied"


def test_restricted_capability_policy_allows_only_configured_capabilities(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    calls: list[str] = []

    def fake_group(group_name: str, **kwargs: object) -> str:
        calls.append(group_name)
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", fake_group)
    allowed = create_group_action("sftp_allowed")
    denied = PlannedAction(
        kind=ActionKind.SET_ACL,
        description="Set ACL",
        parameters={
            "path": "/sftp/customer-a/inbound",
            "target_type": "group",
            "target": "sftp_customer_a_upload",
            "permissions": "rwx",
        },
    )
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
        execution_policy=ExecutionPolicy(
            mode=ExecutionPolicyMode.RESTRICTED_CAPABILITIES,
            allowed_capabilities=frozenset({ExecutionCapability.GROUP_CREATE}),
        ),
    )

    assert service.apply_action(allowed, approval_for_action(allowed, approved_by="admin"), actor="worker").status is ApplyStatus.APPLIED
    with pytest.raises(ApplyRefusedError, match="capability is not allowed"):
        service.apply_action(denied, approval_for_action(denied, approved_by="admin"), actor="worker")

    assert calls == ["sftp_allowed"]


def test_future_privileged_policy_placeholder_denies_execution(session: Session) -> None:
    action = create_group_action()
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
        execution_policy=ExecutionPolicy(mode=ExecutionPolicyMode.FUTURE_PRIVILEGED),
    )

    with pytest.raises(ApplyRefusedError, match="future privileged execution mode is not implemented"):
        service.apply_action(action, approval_for_action(action, approved_by="admin"), actor="worker")


@pytest.mark.parametrize(
    ("action", "patched_name", "expected"),
    [
        (
            PlannedAction(
                kind=ActionKind.ENSURE_DIRECTORY,
                description="Ensure directory",
                parameters={"path": "/sftp/customer-a/inbound"},
            ),
            "ensure_directory",
            ("/sftp/customer-a/inbound",),
        ),
        (create_group_action(), "ensure_group", ("sftp_customer_a_upload",)),
        (
            PlannedAction(
                kind=ActionKind.CREATE_USER,
                description="Create Linux user",
                parameters={"username": "alice"},
            ),
            "ensure_user",
            ("alice",),
        ),
        (
            PlannedAction(
                kind=ActionKind.ADD_GROUP_MEMBERSHIP,
                description="Add membership",
                parameters={"username": "alice", "group": "sftp_customer_a_upload"},
            ),
            "ensure_group_membership",
            ("alice", "sftp_customer_a_upload"),
        ),
        (
            PlannedAction(
                kind=ActionKind.REMOVE_USER_FROM_GROUP,
                description="Remove membership",
                parameters={"username": "alice", "group": "sftp_customer_a_upload"},
                destructive=True,
                requires_approval=True,
            ),
            "remove_group_membership",
            ("alice", "sftp_customer_a_upload"),
        ),
        (
            PlannedAction(
                kind=ActionKind.SET_ACL,
                description="Set ACL",
                parameters={
                    "path": "/sftp/customer-a/inbound",
                    "target_type": "group",
                    "target": "sftp_customer_a_upload",
                    "permissions": "rwx",
                },
            ),
            "ensure_group_acl",
            ("/sftp/customer-a/inbound", "sftp_customer_a_upload", "rwx"),
        ),
        (
            PlannedAction(
                kind=ActionKind.SET_DEFAULT_ACL,
                description="Set default ACL",
                parameters={
                    "path": "/sftp/customer-a/inbound",
                    "target_type": "group",
                    "target": "sftp_customer_a_upload",
                    "permissions": "rwx",
                },
            ),
            "ensure_group_default_acl",
            ("/sftp/customer-a/inbound", "sftp_customer_a_upload", "rwx"),
        ),
        (
            PlannedAction(
                kind=ActionKind.SYNC_AUTHORIZED_KEYS,
                description="Sync authorized_keys",
                parameters={
                    "target_user": "alice",
                    "target_path": "managed-account://alice/authorized_keys",
                    "desired_keys": [{"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdispatchkeymaterial123456"}],
                },
            ),
            "ensure_authorized_keys",
            ("alice", ({"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdispatchkeymaterial123456"},)),
        ),
        (
            PlannedAction(
                kind=ActionKind.REMOVE_AUTHORIZED_KEY,
                description="Remove authorized_key",
                parameters={
                    "target_user": "alice",
                    "target_path": "managed-account://alice/authorized_keys",
                    "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEremoveapplykeymaterial12",
                },
                destructive=True,
                requires_approval=True,
            ),
            "remove_authorized_key",
            ("alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEremoveapplykeymaterial12"),
        ),
    ],
)
def test_supported_action_kinds_dispatch_to_safe_linux_primitives(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
    action: PlannedAction,
    patched_name: str,
    expected: tuple[str, ...],
) -> None:
    calls: list[tuple[object, ...]] = []

    def fake_primitive(*args: object, **kwargs: object) -> str:
        calls.append(args)
        assert kwargs["executor"].enable_real_execution is True
        assert kwargs["actor"] == "worker"
        return "applied"

    monkeypatch.setattr(f"sftp_access_manager.core.apply.{patched_name}", fake_primitive)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    approval = approval_for_action(action, approved_by="admin")

    if action.kind in (ActionKind.SET_ACL, ActionKind.SET_DEFAULT_ACL):
        with pytest.raises(ApplyRefusedError, match="persisted job"):
            service.apply_action(action, approval, actor="worker")
        assert not calls
        return
    result = service.apply_action(action, approval, actor="worker")

    assert result.status is ApplyStatus.APPLIED
    assert result.result == "applied"
    assert calls == [expected]
    assert [event.action for event in AuditEventRepository(session).list()] == [
        "apply_policy_decision",
        "apply_started",
        "apply_action_applied",
    ]


@pytest.mark.parametrize(
    ("action_kind", "canonical_kind", "patched_name", "parameters"),
    [
        (
            ActionKind.CREATE_DIRECTORY,
            ActionKind.CREATE_DIRECTORY,
            "ensure_directory",
            {"path": "/sftp/customer-a/inbound"},
        ),
        (
            ActionKind.ENSURE_DIRECTORY,
            ActionKind.CREATE_DIRECTORY,
            "ensure_directory",
            {"path": "/sftp/customer-a/inbound"},
        ),
        (
            ActionKind.CREATE_FOLDER,
            ActionKind.CREATE_DIRECTORY,
            "ensure_directory",
            {"path": "/sftp/customer-a/inbound"},
        ),
        (
            ActionKind.ADD_GROUP_MEMBERSHIP,
            ActionKind.ADD_GROUP_MEMBERSHIP,
            "ensure_group_membership",
            {"username": "alice", "group": "sftp_customer_a_upload"},
        ),
        (
            ActionKind.ADD_USER_TO_GROUP,
            ActionKind.ADD_GROUP_MEMBERSHIP,
            "ensure_group_membership",
            {"username": "alice", "group": "sftp_customer_a_upload"},
        ),
    ],
)
def test_apply_aliases_normalize_before_dispatch_and_audit(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
    action_kind: ActionKind,
    canonical_kind: ActionKind,
    patched_name: str,
    parameters: dict[str, object],
) -> None:
    calls = 0

    def fake_primitive(*args: object, **kwargs: object) -> str:
        nonlocal calls
        calls += 1
        return "applied"

    monkeypatch.setattr(f"sftp_access_manager.core.apply.{patched_name}", fake_primitive)
    action = PlannedAction(kind=action_kind, description="Apply alias", parameters=parameters)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    approval = approval_for_action(action, approved_by="admin")

    result = service.apply_action(action, approval, actor="worker")

    assert canonical_action_kind(action) is canonical_kind
    assert result.status is ApplyStatus.APPLIED
    assert calls == 1
    events = AuditEventRepository(session).list()
    assert [event.action for event in events] == ["apply_policy_decision", "apply_started", "apply_action_applied"]
    assert [event.metadata_json["action_kind"] for event in events] == [
        canonical_kind.value,
        canonical_kind.value,
        canonical_kind.value,
    ]


def test_audit_events_emitted_for_apply_failure(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    action = create_group_action()

    def failing_primitive(*args: object, **kwargs: object) -> object:
        raise RuntimeError("permission denied")

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", failing_primitive)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    approval = approval_for_action(action, approved_by="admin")

    result = service.apply_action(action, approval, actor="worker")

    assert result.status is ApplyStatus.FAILED
    assert result.error == "permission denied"
    assert [event.action for event in AuditEventRepository(session).list()] == [
        "apply_policy_decision",
        "apply_started",
        "apply_action_failed",
    ]


def test_apply_plan_accepts_existing_action_plan_with_hash_approvals(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    action = create_group_action()

    def fake_primitive(*args: object, **kwargs: object) -> str:
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", fake_primitive)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    approval = approval_for_action(action, approved_by="admin")

    results = service.apply_plan(ActionPlan(actions=(action,), dry_run=True), {approval.action_hash: approval}, actor="worker")

    assert [result.status for result in results] == [ApplyStatus.APPLIED]


def test_persistent_actions_store_hash_and_initial_state(session: Session) -> None:
    action = create_group_action()
    service = ApplyService(executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)
    records = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=job_action_repository(session),
    )

    assert len(records) == 1
    record = records[0]
    assert record.planned_action_hash == planned_action_hash(action)
    assert record.approval_required is True
    assert record.approved is False
    assert record.apply_status == ApplyStatus.PENDING.value
    assert record.execution_attempts == 0


def test_persistent_path_action_stores_review_scope_metadata(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.SET_DEFAULT_ACL,
        description="Set default ACL",
        parameters={
            "path": "/sftp/customer-a/inbound",
            "target_type": "group",
            "target": "sftp_customer_a_upload",
            "permissions": "rwx",
        },
    )
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp", "/sftp/customer-a"),
        real_execution_enabled=True,
    )

    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=job_action_repository(session),
    )[0]

    assert record.resource_type == "default_acl"
    assert record.resource_scope == "/sftp/customer-a/inbound"
    assert record.resource_id is None
    assert record.managed_root == "/sftp/customer-a"


def test_persistent_non_path_action_does_not_guess_review_scope(session: Session) -> None:
    action = create_group_action("sftp_customer_a_upload")
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp/customer-a",),
        real_execution_enabled=True,
    )

    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=job_action_repository(session),
    )[0]

    assert record.resource_type == "group"
    assert record.resource_scope is None
    assert record.resource_id == "sftp_customer_a_upload"
    assert record.managed_root is None


def test_persistent_create_user_action_uses_single_managed_root_review_scope(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.CREATE_USER,
        description="Create Linux user alice",
        parameters={"username": "alice"},
    )
    service = ApplyService(executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)

    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=job_action_repository(session),
    )[0]

    assert record.resource_type == "user"
    assert record.resource_scope == "/sftp"
    assert record.resource_id == "alice"
    assert record.managed_root == "/sftp"


def test_persistent_create_user_action_rejects_ambiguous_review_scope(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.CREATE_USER,
        description="Create Linux user alice",
        parameters={"username": "alice"},
    )
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp/customer-a", "/sftp/customer-b"),
        real_execution_enabled=True,
    )

    with pytest.raises(ValueError, match="unambiguous resource_scope"):
        service.create_persistent_actions(
            job_id=create_job_id(session),
            plan=ActionPlan(actions=(action,), dry_run=True),
            repository=job_action_repository(session),
        )


def test_persistent_create_user_action_accepts_explicit_managed_review_scope(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.CREATE_USER,
        description="Create Linux user alice",
        parameters={"username": "alice", "resource_scope": "/sftp/customer-a"},
    )
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp/customer-a", "/sftp/customer-b"),
        real_execution_enabled=True,
    )

    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=job_action_repository(session),
    )[0]

    assert record.resource_type == "user"
    assert record.resource_scope == "/sftp/customer-a"
    assert record.resource_id == "alice"
    assert record.managed_root == "/sftp/customer-a"


def test_persistent_create_user_action_rejects_password_parameters(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.CREATE_USER,
        description="Create Linux user alice",
        parameters={"username": "alice", "password": "not-supported"},
    )
    service = ApplyService(executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)

    with pytest.raises(ValueError, match="unsupported parameters: password"):
        service.create_persistent_actions(
            job_id=create_job_id(session),
            plan=ActionPlan(actions=(action,), dry_run=True),
            repository=job_action_repository(session),
        )


def test_persistent_authorized_keys_action_stores_review_scope_metadata(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.SYNC_AUTHORIZED_KEYS,
        description="Sync authorized_keys for alice",
        parameters={
            "resource_type": "authorized_keys",
            "resource_scope": "/sftp/customer-a",
            "target_user": "alice",
            "target_path": "managed-account://alice/authorized_keys",
            "desired_keys": [{"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEscopedkeymaterial123456"}],
        },
    )
    service = ApplyService(executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)

    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=job_action_repository(session),
    )[0]

    assert record.resource_type == "authorized_keys"
    assert record.resource_scope == "/sftp/customer-a"
    assert record.resource_id == "alice"
    assert record.managed_root == "/sftp"


def test_persistent_authorized_keys_action_rejects_private_key_payload(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.SYNC_AUTHORIZED_KEYS,
        description="Sync authorized_keys for alice",
        parameters={
            "target_user": "alice",
            "target_path": "managed-account://alice/authorized_keys",
            "desired_keys": [
                {
                    "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEpubliconlymaterial123456",
                    "private_key": "not-allowed",
                }
            ],
        },
    )
    service = ApplyService(executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)

    with pytest.raises(ValueError, match="unsupported fields: private_key"):
        service.create_persistent_actions(
            job_id=create_job_id(session),
            plan=ActionPlan(actions=(action,), dry_run=True),
            repository=job_action_repository(session),
        )


def test_persistent_remove_authorized_key_action_stores_review_scope_metadata(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.REMOVE_AUTHORIZED_KEY,
        description="Remove disabled authorized_key for alice",
        parameters={
            "resource_type": "authorized_keys",
            "resource_scope": "/sftp/customer-a",
            "target_user": "alice",
            "target_path": "managed-account://alice/authorized_keys",
            "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEpersistentremoveauthkey12",
        },
        destructive=True,
        requires_approval=True,
    )
    service = ApplyService(executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)

    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=job_action_repository(session),
    )[0]

    assert record.resource_type == "authorized_keys"
    assert record.resource_scope == "/sftp/customer-a"
    assert record.resource_id == "alice"
    assert record.managed_root == "/sftp"
    assert record.action_kind == "remove_authorized_key"
    assert record.canonical_action_kind == "remove_authorized_key"


def test_persistent_remove_authorized_key_action_rejects_private_key_payload(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.REMOVE_AUTHORIZED_KEY,
        description="Remove disabled authorized_key for alice",
        parameters={
            "target_user": "alice",
            "target_path": "managed-account://alice/authorized_keys",
            "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEpublicremoveauthkey123",
            "private_key": "not-allowed",
        },
        destructive=True,
        requires_approval=True,
    )
    service = ApplyService(executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)

    with pytest.raises(ValueError, match="unsupported parameters: private_key"):
        service.create_persistent_actions(
            job_id=create_job_id(session),
            plan=ActionPlan(actions=(action,), dry_run=True),
            repository=job_action_repository(session),
        )


def test_persistent_action_uses_explicit_review_scope_metadata(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.CREATE_GROUP,
        description="Create Linux group sftp_customer_a_upload",
        parameters={
            "group": "sftp_customer_a_upload",
            "resource_type": "group",
            "resource_scope": "/sftp/customer-a",
            "resource_id": "role-customer-a-upload",
        },
    )
    service = ApplyService(executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)

    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=job_action_repository(session),
    )[0]

    assert record.resource_type == "group"
    assert record.resource_scope == "/sftp/customer-a"
    assert record.resource_id == "role-customer-a-upload"
    assert record.managed_root == "/sftp"
    assert record.planned_action_hash == planned_action_hash(action)


def test_persistent_action_serialization_reconstructs_execution_without_secrets(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.SET_ACL,
        description="Set ACL",
        parameters={
            "path": "/sftp/customer-a/inbound",
            "target_type": "group",
            "target": "sftp_customer_a_upload",
            "permissions": "rwx",
        },
    )
    service = ApplyService(executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=job_action_repository(session),
    )[0]

    reconstructed = deserialize_planned_action(record.action)

    assert reconstructed == action
    assert "private_key" not in str(record.action)
    assert "password" not in str(record.action)
    assert "secret" not in str(record.action)


def test_persistent_approval_records_hash_approver_and_reason(session: Session) -> None:
    action = create_group_action()
    repository = job_action_repository(session)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]

    approval = service.approve_persistent_action(
        record,
        repository=repository,
        approved_by="admin",
        approval_reason="ticket-123",
    )

    assert approval.approved is True
    assert approval.apply_status is ApplyStatus.APPROVED
    assert record.approved_by == "admin"
    assert record.approval_reason == "ticket-123"
    assert record.planned_action_hash == planned_action_hash(action)
    assert [event.action for event in AuditEventRepository(session).list()] == ["apply_approval_recorded"]


def test_persistent_approval_and_audit_share_transaction(session: Session) -> None:
    action = create_group_action()
    repository = job_action_repository(session)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]
    session.commit()

    service.approve_persistent_action(record, repository=repository, approved_by="admin")
    session.rollback()
    reloaded = repository.get(record.id)

    assert reloaded is not None
    assert reloaded.approved is False
    assert reloaded.apply_status == ApplyStatus.PENDING.value
    assert AuditEventRepository(session).list() == []


def test_persistent_state_and_audit_must_use_same_session(session: Session) -> None:
    other_engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(other_engine)
    other_session = sessionmaker(bind=other_engine)()
    try:
        action = create_group_action()
        repository = job_action_repository(session)
        service = ApplyService(
            executor=ApplyFakeExecutor(),
            managed_roots=("/sftp",),
            real_execution_enabled=True,
            audit=audit_logger(other_session),
        )
        record = ApplyService(
            executor=ApplyFakeExecutor(),
            managed_roots=("/sftp",),
            real_execution_enabled=True,
        ).create_persistent_actions(
            job_id=create_job_id(session),
            plan=ActionPlan(actions=(action,), dry_run=True),
            repository=repository,
        )[0]

        with pytest.raises(RuntimeError, match="same database session"):
            service.approve_persistent_action(record, repository=repository, approved_by="admin")
    finally:
        other_session.close()
        other_engine.dispose()


def test_persistent_reapproval_updates_metadata_and_audits_change(session: Session) -> None:
    action = create_group_action()
    repository = job_action_repository(session)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]

    service.approve_persistent_action(record, repository=repository, approved_by="admin", approval_reason="first")
    service.approve_persistent_action(record, repository=repository, approved_by="lead", approval_reason="second")

    assert record.approved_by == "lead"
    assert record.approval_reason == "second"
    assert [event.action for event in AuditEventRepository(session).list()] == [
        "apply_approval_recorded",
        "apply_approval_changed",
    ]


def test_persistent_apply_refuses_tampered_action_after_approval(session: Session) -> None:
    action = create_group_action("sftp_original")
    repository = job_action_repository(session)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]
    service.approve_persistent_action(record, repository=repository, approved_by="admin")
    record.action = {
        **record.action,
        "parameters": {"group": "sftp_tampered"},
    }

    with pytest.raises(ApplyRefusedError, match="hash"):
        service.apply_persistent_action(record, repository=repository, actor="worker")

    assert record.apply_status == ApplyStatus.REFUSED.value
    assert record.apply_error == "approval hash does not match planned action"


@pytest.mark.parametrize("kind", [ActionKind.SET_ACL, ActionKind.SET_DEFAULT_ACL])
@pytest.mark.parametrize("current,planned", [(None, "rwx"), ("read", "rwx"), ("write", "r-x"), ("write", "rwx")])
def test_acl_write_rechecks_grants(session: Session, kind: ActionKind, current: str | None, planned: str) -> None:
    role = RoleRepository(session).create(name="partners", linux_group="sftp_partners")
    folder = FolderRepository(session).create(path="/sftp/shared", owner="alice", group="sftp_users", mode=0o750)
    grants = PermissionGrantRepository(session)
    grant = grants.create(role=role, folder=folder, permission="read" if planned == "r-x" else "write")
    action = PlannedAction(kind=kind, description="Set ACL", parameters={
        "path": folder.path, "target": role.linux_group, "permissions": planned,
    })
    worker = WorkerApplyService(session, executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)
    record, = worker.apply.create_persistent_actions(
        job_id=create_job_id(session), plan=ActionPlan(actions=(action,)), repository=worker.actions,
    )
    worker.apply.approve_persistent_action(record, repository=worker.actions, approved_by="admin")
    if current is None:
        grants.set_enabled(grant, False, actor="admin", reason="retire")
    else:
        grants.update(grant, permission=current)
    method = "ensure_group_acl" if kind == ActionKind.SET_ACL else "ensure_group_default_acl"
    with patch(f"sftp_access_manager.core.apply.{method}") as primitive:
        summary = worker.apply_job_action(record.id)
        if current == "write" and planned == "rwx":
            assert summary.applied_count == 1
            primitive.assert_called_once()
        else:
            assert summary.refused_count == 1
            primitive.assert_not_called()


def test_bulk_removal_checks_revoked_path_and_deduplicates(session: Session) -> None:
    principal = Mock()
    action = PlannedAction(
        kind=ActionKind.REMOVE_ACL, description="Remove obsolete ACL",
        parameters={"path": "/sftp/previous"}, destructive=True, requires_approval=True,
    )
    plan = ActionPlan(actions=(action,), dry_run=True)
    with patch("sftp_access_manager.api.app.require_permission_scope") as gate:
        assert scoped_reconcile_plan(session, principal, [plan, plan]).actions == (action,)
        assert gate.call_count == 2
        for permission in (RECONCILE_PLAN_READ, JOB_CREATE):
            gate.assert_any_call(session, principal, permission, "/sftp/previous")
        gate.side_effect = PermissionError
        with pytest.raises(PermissionError):
            scoped_reconcile_plan(session, principal, [plan])


@pytest.mark.parametrize("default", [False, True])
@pytest.mark.parametrize("case", ["remove", "absent", "restored", "changed", "failed_verify", "recursive"])
def test_worker_acl_removal(session: Session, tmp_path: Path, default: bool, case: str) -> None:
    target = tmp_path / "inbound"
    target.mkdir()
    path = str(target)
    role = RoleRepository(session).create(name="partners", linux_group="sftp_partners")
    folder = FolderRepository(session).create(path=path, owner="alice", group="sftp_users", mode=0o750)
    entry = PosixAclEntry(path=path, entry_type="group", qualifier=role.linux_group, permissions="rwx", default=default)
    action = unexpected_acl_item(folder, entry, role).suggested_planned_action
    assert action is not None
    commands: list[tuple[str, ...]] = []
    prefix = "default:" if default else ""
    other = "" if default else "default:"

    class Host(ApplyFakeExecutor):
        present = case != "absent"

        def run(self, args: Sequence[str]) -> CommandResult:
            commands.append(tuple(args))
            if args[0] == "getfacl":
                output = f"# file: {path}\nuser::rwx\ngroup::r-x\nother::---\n{other}group:sftp_partners:rwx\n"
                if self.present:
                    perms = "r-x" if case == "changed" else "rwx"
                    output += f"{prefix}group:sftp_partners:{perms}\n"
            elif args[0] == "getent":
                output = "sftp_partners:x:2000:\n"
            else:
                assert args[0] == "setfacl"
                self.present = case == "failed_verify"
                output = ""
            return CommandResult(args=tuple(args), returncode=0, stdout=output, stderr="", dry_run=False)

    capability = ExecutionCapability.ACL_REMOVE_DEFAULT if default else ExecutionCapability.ACL_REMOVE_ACCESS
    worker = WorkerApplyService(
        session, executor=Host(), managed_roots=(str(tmp_path),), real_execution_enabled=True,
        execution_policy=ExecutionPolicy(ExecutionPolicyMode.RESTRICTED_CAPABILITIES, frozenset({capability})),
    )
    plan = ActionPlan(actions=(action,), dry_run=True)
    job_id = create_job_id(session)
    if case == "recursive":
        action.parameters["recursive"] = True
        with pytest.raises(ValueError, match="single-entry"):
            worker.apply.create_persistent_actions(job_id=job_id, plan=plan, repository=worker.actions)
        return
    record, = worker.apply.create_persistent_actions(job_id=job_id, plan=plan, repository=worker.actions)
    assert record.resource_scope == path
    assert worker.apply_job_action(record.id).applied_count == 0
    assert not commands
    worker.apply.approve_persistent_action(record, repository=worker.actions, approved_by="admin")
    if case == "restored":
        PermissionGrantRepository(session).create(role=role, folder=folder, permission="read")
    summary = worker.apply_job_action(record.id)
    if case == "restored":
        assert summary.refused_count == 1 and not commands
        return
    writes = [cmd for cmd in commands if cmd[0] == "setfacl"]
    flags = ("-d",) if default else ()
    if case in {"remove", "failed_verify"}:
        assert writes == [("setfacl", "-n", *flags, "-x", "g:sftp_partners", path)]
        assert commands[-1][0] == "getfacl"
    else:
        assert not writes
    events = [event.result for event in AuditEventRepository(session).list() if event.action == "acl_removal"]
    if case in {"changed", "failed_verify"}:
        assert summary.failed_count == 1
        assert events == ["started", "failed"]
        if case == "failed_verify":
            assert worker.apply_job_action(record.id).applied_count == 0
            case = "remove"
            assert worker.apply_job_action(record.id, retry_failed=True).applied_count == 1
    else:
        assert summary.applied_count == 1
        assert events == ["started", "verified" if case == "remove" else "already_absent"]


def test_persistent_apply_state_transitions_to_applied(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    action = create_group_action()
    repository = job_action_repository(session)

    def fake_primitive(*args: object, **kwargs: object) -> str:
        return "applied"

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", fake_primitive)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]
    service.approve_persistent_action(record, repository=repository, approved_by="admin")

    result = service.apply_persistent_action(record, repository=repository, actor="worker")

    assert result.status is ApplyStatus.APPLIED
    assert record.apply_status == ApplyStatus.APPLIED.value
    assert record.execution_attempts == 1
    assert record.applied_by == "worker"
    assert record.applied_at is not None
    assert record.apply_error is None


def test_persistent_apply_state_and_audit_share_transaction(
    monkeypatch: pytest.MonkeyPatch,
    session: Session,
) -> None:
    action = create_group_action()
    repository = job_action_repository(session)
    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", lambda *args, **kwargs: "applied")
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]
    service.approve_persistent_action(record, repository=repository, approved_by="admin")
    session.commit()

    service.apply_persistent_action(record, repository=repository, actor="worker")
    session.rollback()
    reloaded = repository.get(record.id)

    assert reloaded is not None
    assert reloaded.apply_status == ApplyStatus.APPROVED.value
    assert reloaded.execution_attempts == 0
    assert [event.action for event in AuditEventRepository(session).list()] == ["apply_approval_recorded"]


def test_persistent_apply_failure_is_persisted(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    action = create_group_action()
    repository = job_action_repository(session)

    def failing_primitive(*args: object, **kwargs: object) -> object:
        raise RuntimeError("permission denied")

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", failing_primitive)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]
    service.approve_persistent_action(record, repository=repository, approved_by="admin")

    result = service.apply_persistent_action(record, repository=repository, actor="worker")

    assert result.status is ApplyStatus.FAILED
    assert record.apply_status == ApplyStatus.FAILED.value
    assert record.apply_error == "permission denied"
    assert record.execution_attempts == 1


def test_persistent_failed_apply_requires_explicit_retry(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    action = create_group_action()
    repository = job_action_repository(session)
    outcomes = iter([RuntimeError("first failure"), "applied"])

    def flaky_primitive(*args: object, **kwargs: object) -> str:
        outcome = next(outcomes)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", flaky_primitive)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]
    service.approve_persistent_action(record, repository=repository, approved_by="admin")

    service.apply_persistent_action(record, repository=repository, actor="worker")
    with pytest.raises(ApplyRefusedError, match="retry"):
        service.apply_persistent_action(record, repository=repository, actor="worker")

    result = service.apply_persistent_action(record, repository=repository, actor="worker", retry_failed=True)

    assert result.status is ApplyStatus.APPLIED
    assert record.execution_attempts == 2
    assert "apply_retried" in [event.action for event in AuditEventRepository(session).list()]


def test_persistent_apply_prevents_double_apply(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    action = create_group_action()
    repository = job_action_repository(session)
    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", lambda *args, **kwargs: "applied")
    service = ApplyService(executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]
    service.approve_persistent_action(record, repository=repository, approved_by="admin")
    service.apply_persistent_action(record, repository=repository, actor="worker")

    with pytest.raises(ApplyRefusedError, match="already applied"):
        service.apply_persistent_action(record, repository=repository, actor="worker")

    assert record.execution_attempts == 1


def test_persistent_apply_prevents_simultaneous_apply(session: Session) -> None:
    action = create_group_action()
    repository = job_action_repository(session)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]
    service.approve_persistent_action(record, repository=repository, approved_by="admin")
    record.apply_status = ApplyStatus.APPLYING.value

    with pytest.raises(ApplyRefusedError, match="already applying"):
        service.apply_persistent_action(record, repository=repository, actor="worker")

    assert record.execution_attempts == 0


def test_persistent_apply_claim_prevents_status_race(monkeypatch: pytest.MonkeyPatch, session: Session) -> None:
    action = create_group_action()
    repository = job_action_repository(session)
    primitive_calls = 0

    def fake_primitive(*args: object, **kwargs: object) -> str:
        nonlocal primitive_calls
        primitive_calls += 1
        return "applied"

    original_claim = repository.claim_for_apply

    def racing_claim(*args: object, **kwargs: object) -> bool:
        record = args[0]
        record.apply_status = ApplyStatus.APPLYING.value
        session.flush()
        return original_claim(*args, **kwargs)

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", fake_primitive)
    monkeypatch.setattr(repository, "claim_for_apply", racing_claim)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]
    service.approve_persistent_action(record, repository=repository, approved_by="admin")

    with pytest.raises(ApplyRefusedError, match="already applying"):
        service.apply_persistent_action(record, repository=repository, actor="worker")

    assert primitive_calls == 0
    assert record.execution_attempts == 0


def test_persistent_apply_supports_authorized_keys_sync(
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
    action = PlannedAction(
        kind=ActionKind.SYNC_AUTHORIZED_KEYS,
        description="Sync authorized_keys",
        parameters={
            "target_user": "alice",
            "target_path": "managed-account://alice/authorized_keys",
            "desired_keys": [{"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEpersistentkeymaterial123456"}],
        },
    )
    repository = job_action_repository(session)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]
    service.approve_persistent_action(record, repository=repository, approved_by="admin")

    result = service.apply_persistent_action(record, repository=repository, actor="worker")

    assert result.status is ApplyStatus.APPLIED
    assert record.apply_status == ApplyStatus.APPLIED.value
    assert calls == [("alice", ({'public_key': 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEpersistentkeymaterial123456'},))]


def test_persistent_apply_supports_authorized_key_removal(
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
    action = PlannedAction(
        kind=ActionKind.REMOVE_AUTHORIZED_KEY,
        description="Remove authorized_key",
        parameters={
            "target_user": "alice",
            "target_path": "managed-account://alice/authorized_keys",
            "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEpersistentremoveauthkey45",
        },
        destructive=True,
        requires_approval=True,
    )
    repository = job_action_repository(session)
    service = ApplyService(
        executor=ApplyFakeExecutor(),
        managed_roots=("/sftp",),
        real_execution_enabled=True,
        audit=audit_logger(session),
    )
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=repository,
    )[0]
    service.approve_persistent_action(record, repository=repository, approved_by="admin")

    result = service.apply_persistent_action(record, repository=repository, actor="worker")

    assert result.status is ApplyStatus.APPLIED
    assert record.apply_status == ApplyStatus.APPLIED.value
    assert calls == [("alice", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEpersistentremoveauthkey45")]


def test_persistent_apply_stores_canonical_alias_kind(session: Session) -> None:
    action = PlannedAction(
        kind=ActionKind.ADD_USER_TO_GROUP,
        description="Add user to group",
        parameters={"username": "alice", "group": "sftp_customer_a_upload"},
    )
    service = ApplyService(executor=ApplyFakeExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)
    record = service.create_persistent_actions(
        job_id=create_job_id(session),
        plan=ActionPlan(actions=(action,), dry_run=True),
        repository=job_action_repository(session),
    )[0]

    assert record.action_kind == "add_user_to_group"
    assert record.canonical_action_kind == "add_group_membership"
