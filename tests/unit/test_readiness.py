"""Unit tests for structured managed-account readiness aggregation."""

from __future__ import annotations

from collections.abc import Iterator, Sequence

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.drift import DriftItem, DriftReport
from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.core.readiness import (
    ReadinessIssueType,
    ReadinessSeverity,
    ReadinessStatus,
    SftpAccountReadiness,
    SftpAccountReadinessCheck,
    SftpAccountReadinessRepositories,
    SftpAccountReadinessService,
    fleet_readiness_for_assessments,
    readiness_summary,
)
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import (
    FolderRepository,
    InboundAuthorizedKeyRepository,
    JobActionRepository,
    JobRepository,
    UserRepository,
)
from sftp_access_manager.linux.executor import CommandResult
from sftp_access_manager.linux.inventory import LinuxInventoryError, LinuxInventoryService

PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEreadinesskeymaterial1234567890"


class ReadinessFakeExecutor:
    """Fake read-only executor for readiness aggregation tests."""

    def __init__(
        self,
        *,
        passwd: str = "alice:x:1001:1001:Alice:/sftp/alice:/sbin/nologin\n",
        root_exists: bool = True,
        inventory_error: bool = False,
    ) -> None:
        self.passwd = passwd
        self.root_exists = root_exists
        self.inventory_error = inventory_error

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        if self.inventory_error:
            raise LinuxInventoryError("inventory unavailable")
        if command == ("getent", "passwd"):
            return result(command, self.passwd)
        if command == ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice"):
            if not self.root_exists:
                return result(command, "", returncode=1)
            return result(command, "/sftp/alice\tdirectory\talice\tsftp_users\t750\t4096\n")
        if command == ("getfacl", "--absolute-names", "/sftp/alice"):
            return result(command, "# file: /sftp/alice\nuser::rwx\ngroup::r-x\nmask::r-x\nother::---\n")
        raise AssertionError(f"unexpected inventory command: {command}")


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with session_factory() as session:
        yield session


def result(args: tuple[str, ...], stdout: str, *, returncode: int = 0) -> CommandResult:
    """Return one fake command result."""
    return CommandResult(args=args, returncode=returncode, stdout=stdout, stderr="not found", dry_run=False)


def create_user(session: Session, *, with_key: bool = True) -> str:
    """Create one desired managed user and linked SFTP root."""
    root = FolderRepository(session).create(path="/sftp/alice", owner="alice", group="sftp_users", mode=0o750)
    user = UserRepository(session).create(username="alice", sftp_root_folder=root)
    if with_key:
        InboundAuthorizedKeyRepository(session).create(
            user_id=user.id,
            public_key=PUBLIC_KEY,
            fingerprint="SHA256:readiness",
        )
    session.commit()
    return user.id


def readiness_service(session: Session, executor: ReadinessFakeExecutor) -> SftpAccountReadinessService:
    """Build readiness aggregation with test dependencies."""
    return SftpAccountReadinessService(
        SftpAccountReadinessRepositories(
            users=UserRepository(session),
            inbound_authorized_keys=InboundAuthorizedKeyRepository(session),
            job_actions=JobActionRepository(session),
        ),
        LinuxInventoryService(executor),
        managed_roots=("/sftp",),
    )


def assess(
    session: Session,
    executor: ReadinessFakeExecutor,
    user_id: str,
    *,
    drift: tuple[DriftItem, ...] = (),
    drift_error: str | None = None,
) -> SftpAccountReadiness:
    """Assess one test account."""
    readiness = readiness_service(session, executor).assess(
        user_id,
        drift_report=None if drift_error is not None else DriftReport(items=drift),
        drift_error=drift_error,
    )
    assert readiness is not None
    return readiness


def check_status(readiness: SftpAccountReadiness, name: str) -> ReadinessStatus:
    """Return one named check status."""
    return next(item.status for item in readiness.checks if item.name == name)


def readiness_check(readiness: SftpAccountReadiness, name: str) -> SftpAccountReadinessCheck:
    """Return one named readiness check."""
    return next(item for item in readiness.checks if item.name == name)


def test_healthy_user_returns_healthy(session: Session) -> None:
    user_id = create_user(session)

    readiness = assess(session, ReadinessFakeExecutor(), user_id)

    assert readiness.overall_status is ReadinessStatus.HEALTHY
    assert all(item.status is ReadinessStatus.HEALTHY for item in readiness.checks)
    assert all(item.issue_type is None for item in readiness.checks)
    assert all(item.remediation_hint is None for item in readiness.checks)


def test_missing_linux_user_returns_failed(session: Session) -> None:
    user_id = create_user(session)

    readiness = assess(session, ReadinessFakeExecutor(passwd="root:x:0:0:root:/root:/bin/bash\n"), user_id)

    assert readiness.overall_status is ReadinessStatus.FAILED
    assert check_status(readiness, "linux_user") is ReadinessStatus.FAILED
    assert readiness_check(readiness, "linux_user").issue_type is ReadinessIssueType.MISSING_USER


def test_missing_managed_root_returns_failed(session: Session) -> None:
    user_id = create_user(session)

    readiness = assess(session, ReadinessFakeExecutor(root_exists=False), user_id)

    assert readiness.overall_status is ReadinessStatus.FAILED
    assert check_status(readiness, "managed_root") is ReadinessStatus.FAILED
    assert readiness_check(readiness, "managed_root").issue_type is ReadinessIssueType.MISSING_MANAGED_ROOT


@pytest.mark.parametrize("resource_type", ["acl", "default_acl"])
def test_required_acl_drift_returns_failed(session: Session, resource_type: str) -> None:
    user_id = create_user(session)

    readiness = assess(session, ReadinessFakeExecutor(), user_id, drift=(drift_item(user_id, resource_type),))

    assert readiness.overall_status is ReadinessStatus.FAILED
    assert check_status(readiness, resource_type) is ReadinessStatus.FAILED
    expected_issue_type = (
        ReadinessIssueType.MISSING_ACL
        if resource_type == "acl"
        else ReadinessIssueType.MISSING_DEFAULT_ACL
    )
    assert readiness_check(readiness, resource_type).issue_type is expected_issue_type


def test_missing_optional_key_metadata_returns_warning(session: Session) -> None:
    user_id = create_user(session, with_key=False)

    readiness = assess(session, ReadinessFakeExecutor(), user_id)

    assert readiness.overall_status is ReadinessStatus.WARNING
    assert check_status(readiness, "inbound_key_metadata") is ReadinessStatus.WARNING
    assert check_status(readiness, "authorized_keys_inventory") is ReadinessStatus.WARNING
    assert readiness_check(readiness, "inbound_key_metadata").issue_type is ReadinessIssueType.MISSING_KEY_METADATA


def test_unknown_inventory_state_returns_unknown(session: Session) -> None:
    user_id = create_user(session)

    readiness = assess(
        session,
        ReadinessFakeExecutor(inventory_error=True),
        user_id,
        drift_error="inventory unavailable",
    )

    assert readiness.overall_status is ReadinessStatus.UNKNOWN
    assert check_status(readiness, "linux_user") is ReadinessStatus.UNKNOWN
    assert check_status(readiness, "managed_root") is ReadinessStatus.UNKNOWN
    assert readiness_check(readiness, "linux_user").issue_type is ReadinessIssueType.INVENTORY_UNAVAILABLE


def test_missing_desired_user_returns_none(session: Session) -> None:
    readiness = readiness_service(session, ReadinessFakeExecutor()).assess(
        "missing-user",
        drift_report=DriftReport(items=()),
    )

    assert readiness is None


def test_pending_reconciliation_action_and_approval_are_visible(session: Session) -> None:
    user_id = create_user(session)
    job = JobRepository(session).create(kind="manual_review", dry_run=False)
    JobActionRepository(session).create(
        job_id=job.id,
        action_index=0,
        action_kind="create_directory",
        canonical_action_kind="create_directory",
        action={"kind": "create_directory", "description": "Create root", "parameters": {"path": "/sftp/alice"}},
        planned_action_hash="hash",
        resource_type="folder",
        resource_scope="/sftp/alice",
    )
    session.commit()

    readiness = assess(session, ReadinessFakeExecutor(), user_id, drift=(drift_item(user_id, "managed_sftp_root"),))

    assert check_status(readiness, "reconciliation_plan") is ReadinessStatus.WARNING
    assert check_status(readiness, "pending_approvals") is ReadinessStatus.WARNING
    assert readiness_check(readiness, "pending_approvals").issue_type is ReadinessIssueType.PENDING_APPROVAL


def test_every_non_healthy_check_has_catalog_guidance(session: Session) -> None:
    user_id = create_user(session, with_key=False)

    readiness = assess(session, ReadinessFakeExecutor(root_exists=False), user_id)

    non_healthy = [item for item in readiness.checks if item.status is not ReadinessStatus.HEALTHY]
    assert non_healthy
    assert all(item.issue_type is not None for item in non_healthy)
    assert all(item.remediation_hint is not None for item in non_healthy)
    assert all(item.remediation_hint.issue_type is item.issue_type for item in non_healthy if item.remediation_hint)


def test_fleet_issue_counts_deduplicate_issue_type_per_visible_user(session: Session) -> None:
    user_id = create_user(session, with_key=False)
    readiness = assess(session, ReadinessFakeExecutor(), user_id)

    fleet = fleet_readiness_for_assessments((readiness,))

    assert fleet.summary.issue_counts == {ReadinessIssueType.MISSING_KEY_METADATA: 1}


def test_readiness_summary_projects_lightweight_counts() -> None:
    summary = readiness_summary(
        readiness_assessment(
            "alice",
            ReadinessStatus.FAILED,
            check_statuses=(ReadinessStatus.FAILED, ReadinessStatus.FAILED, ReadinessStatus.WARNING),
            pending_action_count=2,
            pending_approval_count=1,
        )
    )

    assert summary.username == "alice"
    assert summary.overall_status is ReadinessStatus.FAILED
    assert summary.blocking_issue_count == 2
    assert summary.warning_count == 1
    assert summary.pending_action_count == 2
    assert summary.pending_approval_count == 1
    assert summary.managed_root == "/sftp/alice"


def test_multiple_healthy_users_are_summarized() -> None:
    fleet = fleet_readiness_for_assessments(
        (
            readiness_assessment("alice", ReadinessStatus.HEALTHY),
            readiness_assessment("bob", ReadinessStatus.HEALTHY),
        )
    )

    assert fleet.summary.healthy == 2
    assert fleet.summary.warning == 0
    assert fleet.summary.failed == 0
    assert fleet.summary.unknown == 0
    assert [item.username for item in fleet.users] == ["alice", "bob"]


@pytest.mark.parametrize(
    ("status_filter", "expected_username"),
    [
        (ReadinessStatus.HEALTHY, "healthy"),
        (ReadinessStatus.WARNING, "warning"),
        (ReadinessStatus.FAILED, "failed"),
        (ReadinessStatus.UNKNOWN, "unknown"),
    ],
)
def test_fleet_status_filters_keep_visible_totals(
    status_filter: ReadinessStatus,
    expected_username: str,
) -> None:
    assessments = tuple(readiness_assessment(status.value, status) for status in ReadinessStatus)

    fleet = fleet_readiness_for_assessments(assessments, status_filter=status_filter)

    assert [item.username for item in fleet.users] == [expected_username]
    assert fleet.summary.healthy == 1
    assert fleet.summary.warning == 1
    assert fleet.summary.failed == 1
    assert fleet.summary.unknown == 1


@pytest.mark.parametrize(
    ("needs_attention", "expected_usernames"),
    [
        (True, ["warning", "failed", "unknown"]),
        (False, ["healthy"]),
    ],
)
def test_fleet_needs_attention_filter(
    needs_attention: bool,
    expected_usernames: list[str],
) -> None:
    assessments = tuple(readiness_assessment(status.value, status) for status in ReadinessStatus)

    fleet = fleet_readiness_for_assessments(assessments, needs_attention=needs_attention)

    assert [item.username for item in fleet.users] == expected_usernames


def readiness_assessment(
    username: str,
    overall_status: ReadinessStatus,
    *,
    check_statuses: tuple[ReadinessStatus, ...] | None = None,
    pending_action_count: int = 0,
    pending_approval_count: int = 0,
) -> SftpAccountReadiness:
    """Build one detailed readiness assessment for fleet projection tests."""
    statuses = check_statuses or (overall_status,)
    return SftpAccountReadiness(
        user_id=f"{username}-id",
        username=username,
        overall_status=overall_status,
        checks=tuple(
            SftpAccountReadinessCheck(
                name=f"check-{index}",
                status=status,
                severity=ReadinessSeverity.INFO,
                details="test check",
            )
            for index, status in enumerate(statuses)
        ),
        managed_root=f"/sftp/{username}",
        pending_action_count=pending_action_count,
        pending_approval_count=pending_approval_count,
    )


def drift_item(user_id: str, resource_type: str) -> DriftItem:
    """Build one user-relevant blocking drift item."""
    return DriftItem(
        severity="high",
        resource_type=resource_type,
        resource_id=user_id,
        message=f"{resource_type} mismatch",
        desired_state={"path": "/sftp/alice"},
        actual_state={"exists": False},
        suggested_planned_action=PlannedAction(
            kind=ActionKind.ENSURE_DIRECTORY,
            description="Ensure managed root",
            parameters={"path": "/sftp/alice"},
        ),
    )
