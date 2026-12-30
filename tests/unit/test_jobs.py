"""Unit tests for worker job orchestration."""

from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import (
    AuditEventRepository,
    FolderRepository,
    PermissionGrantRepository,
    RoleRepository,
    UserRepository,
)
from sftp_access_manager.worker.jobs import JobService, JobStatus, JobType


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with session_factory() as session:
        yield session


def create_policy_records(session: Session) -> None:
    users = UserRepository(session)
    roles = RoleRepository(session)
    folders = FolderRepository(session)
    permissions = PermissionGrantRepository(session)

    alice = users.create(username="alice")
    role = roles.create(name="customer_a_upload", linux_group="sftp_customer_a_upload")
    users.add_role(alice, role)
    folder = folders.create(
        path="/sftp/customer-a/inbound",
        owner="alice",
        group="sftp_customer_a_upload",
        mode=0o770,
    )
    permissions.create(role=role, folder=folder, permission="write")
    session.commit()


def test_preview_apply_policy_job_runs_dry_run_plan_and_stores_rendered_actions(session: Session) -> None:
    create_policy_records(session)
    service = JobService(session, managed_root="/sftp")

    job = service.create_job(JobType.PREVIEW_APPLY_POLICY, actor="admin")
    session.commit()

    assert job.kind == JobType.PREVIEW_APPLY_POLICY.value
    assert job.status == JobStatus.PENDING.value
    assert job.dry_run is True

    execution = service.execute_job(job.id, actor="worker")

    assert execution.plan is not None
    assert execution.job.status == JobStatus.SUCCEEDED.value
    assert execution.job.error is None
    assert execution.job.logs == [
        "DRY RUN: groupadd sftp_customer_a_upload",
        "DRY RUN: useradd alice",
        "DRY RUN: usermod -aG sftp_customer_a_upload alice",
        "DRY RUN: mkdir -p /sftp/customer-a/inbound",
        "DRY RUN: setfacl -m g:sftp_customer_a_upload:rwx /sftp/customer-a/inbound",
    ]
    assert execution.job.result == {
        "dry_run": True,
        "actions": [
            {
                "kind": "create_group",
                "description": "Create Linux group sftp_customer_a_upload",
                "parameters": {"group": "sftp_customer_a_upload"},
                "destructive": False,
            },
            {
                "kind": "create_user",
                "description": "Create Linux user alice",
                "parameters": {"username": "alice"},
                "destructive": False,
            },
            {
                "kind": "add_user_to_group",
                "description": "Add user alice to group sftp_customer_a_upload",
                "parameters": {"username": "alice", "group": "sftp_customer_a_upload"},
                "destructive": False,
            },
            {
                "kind": "ensure_directory",
                "description": "Ensure managed directory /sftp/customer-a/inbound",
                "parameters": {"path": "/sftp/customer-a/inbound"},
                "destructive": False,
            },
            {
                "kind": "set_acl",
                "description": "Set ACL group:sftp_customer_a_upload:rwx on /sftp/customer-a/inbound",
                "parameters": {
                    "path": "/sftp/customer-a/inbound",
                    "target_type": "group",
                    "target": "sftp_customer_a_upload",
                    "permissions": "rwx",
                    "acl_entry": "group:sftp_customer_a_upload:rwx",
                },
                "destructive": False,
            },
        ],
        "rendered_actions": execution.job.logs,
    }
    audit_events = AuditEventRepository(session).list_for_target(target_type="job", target_id=job.id)
    assert [event.action for event in audit_events] == [
        "job_created",
        "job_started",
        "policy_plan_generated",
        "job_succeeded",
    ]
    assert [event.actor for event in audit_events] == ["admin", "worker", "worker", "worker"]
    assert [event.result for event in audit_events] == [
        "pending",
        "running",
        "succeeded",
        "succeeded",
    ]
    assert audit_events[0].metadata_json == {"job_type": "preview_apply_policy", "dry_run": True}
    assert audit_events[2].metadata_json == {"action_count": 5}
    assert audit_events[3].metadata_json == {"job_type": "preview_apply_policy", "action_count": 5}


def test_plan_policy_job_can_target_single_user(session: Session) -> None:
    create_policy_records(session)
    user = UserRepository(session).get_by_username("alice")
    assert user is not None
    service = JobService(session, managed_root="/sftp")
    job = service.create_job(JobType.PLAN_POLICY, payload={"user_id": user.id})
    session.commit()

    execution = service.execute_job(job.id)

    assert execution.plan is not None
    assert execution.job.status == JobStatus.SUCCEEDED.value
    assert len(execution.plan.actions) == 5


def test_non_dry_run_policy_job_fails_without_executing_commands(session: Session) -> None:
    create_policy_records(session)
    service = JobService(session, managed_root="/sftp")
    job = service.create_job(JobType.PREVIEW_APPLY_POLICY, dry_run=False)
    session.commit()

    execution = service.execute_job(job.id)

    assert execution.plan is None
    assert execution.job.status == JobStatus.FAILED.value
    assert execution.job.error == "only dry-run jobs are supported"
    assert execution.job.logs == []
    audit_events = AuditEventRepository(session).list_for_target(target_type="job", target_id=job.id)
    assert [event.action for event in audit_events] == [
        "job_created",
        "job_started",
        "job_failed",
    ]
    assert audit_events[-1].result == "failed"
    assert audit_events[-1].details == {"error": "only dry-run jobs are supported"}


def test_unimplemented_job_type_fails_cleanly(session: Session) -> None:
    service = JobService(session)
    job = service.create_job(JobType.CREATE_USER, payload={"username": "alice"})
    session.commit()

    execution = service.execute_job(job.id)

    assert execution.plan is None
    assert execution.job.status == JobStatus.FAILED.value
    assert execution.job.error == "job type is not implemented yet: create_user"
