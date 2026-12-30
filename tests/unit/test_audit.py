"""Unit tests for audit event storage and logging."""

from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.audit.event_store import AuditEventStore
from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import AuditEventRepository


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with session_factory() as session:
        yield session


def test_audit_logger_appends_structured_job_lifecycle_event(session: Session) -> None:
    logger = AuditLogger(AuditEventStore(AuditEventRepository(session)))

    event = logger.job_created(
        actor="admin",
        job_id="job-1",
        job_type="apply_policy",
        dry_run=True,
    )
    session.commit()

    stored = AuditEventRepository(session).get(event.id)
    assert stored is not None
    assert stored.actor == "admin"
    assert stored.action == "job_created"
    assert stored.target_type == "job"
    assert stored.target_id == "job-1"
    assert stored.result == "pending"
    assert stored.message == "Job created: apply_policy"
    assert stored.metadata_json == {"job_type": "apply_policy", "dry_run": True}
    assert stored.details == {}
    assert stored.timestamp is not None


def test_audit_logger_appends_directory_creation_events(session: Session) -> None:
    logger = AuditLogger(AuditEventStore(AuditEventRepository(session)))

    logger.directory_creation_planned(actor="admin", path="/tmp/sftp-manager-test/inbound", dry_run=True)
    logger.directory_creation_executed(
        actor="worker",
        path="/tmp/sftp-manager-test/inbound",
        dry_run=False,
        result="succeeded",
        command=("mkdir", "-p", "/tmp/sftp-manager-test/inbound"),
    )
    session.commit()

    events = AuditEventRepository(session).list()
    assert [event.action for event in events] == [
        "directory_creation_planned",
        "directory_creation_executed",
    ]
    assert events[0].target_type == "directory"
    assert events[0].target_id == "/tmp/sftp-manager-test/inbound"
    assert events[0].metadata_json == {"dry_run": True}
    assert events[1].details == {"command": ["mkdir", "-p", "/tmp/sftp-manager-test/inbound"]}


def test_audit_logger_appends_group_creation_events(session: Session) -> None:
    logger = AuditLogger(AuditEventStore(AuditEventRepository(session)))

    logger.group_creation_planned(actor="admin", group_name="sftp_customer_a_upload", dry_run=True)
    logger.group_creation_executed(
        actor="worker",
        group_name="sftp_customer_a_upload",
        dry_run=False,
        result="succeeded",
        command=("groupadd", "sftp_customer_a_upload"),
    )
    session.commit()

    events = AuditEventRepository(session).list()
    assert [event.action for event in events] == [
        "group_creation_planned",
        "group_creation_executed",
    ]
    assert events[0].target_type == "group"
    assert events[0].target_id == "sftp_customer_a_upload"
    assert events[0].metadata_json == {"dry_run": True}
    assert events[1].details == {"command": ["groupadd", "sftp_customer_a_upload"]}


def test_audit_logger_appends_group_membership_events(session: Session) -> None:
    logger = AuditLogger(AuditEventStore(AuditEventRepository(session)))

    logger.group_membership_planned(
        actor="admin",
        username="alice",
        group_name="sftp_customer_a_upload",
        dry_run=True,
    )
    logger.group_membership_executed(
        actor="worker",
        username="alice",
        group_name="sftp_customer_a_upload",
        dry_run=False,
        result="succeeded",
        command=("usermod", "-aG", "sftp_customer_a_upload", "alice"),
    )
    session.commit()

    events = AuditEventRepository(session).list()
    assert [event.action for event in events] == [
        "group_membership_planned",
        "group_membership_executed",
    ]
    assert events[0].target_type == "group_membership"
    assert events[0].target_id == "alice:sftp_customer_a_upload"
    assert events[0].metadata_json == {
        "dry_run": True,
        "username": "alice",
        "group_name": "sftp_customer_a_upload",
    }
    assert events[1].details == {"command": ["usermod", "-aG", "sftp_customer_a_upload", "alice"]}


def test_audit_logger_appends_group_membership_removal_events(session: Session) -> None:
    logger = AuditLogger(AuditEventStore(AuditEventRepository(session)))

    logger.group_membership_removal_planned(
        actor="admin",
        username="alice",
        group_name="sftp_customer_a_upload",
        dry_run=True,
    )
    logger.group_membership_removal_executed(
        actor="worker",
        username="alice",
        group_name="sftp_customer_a_upload",
        dry_run=False,
        result="succeeded",
        command=("gpasswd", "-d", "alice", "sftp_customer_a_upload"),
    )
    session.commit()

    events = AuditEventRepository(session).list()
    assert [event.action for event in events] == [
        "group_membership_removal_planned",
        "group_membership_removal_executed",
    ]
    assert events[0].target_type == "group_membership"
    assert events[0].target_id == "alice:sftp_customer_a_upload"
    assert events[0].metadata_json == {
        "dry_run": True,
        "username": "alice",
        "group_name": "sftp_customer_a_upload",
    }
    assert events[1].details == {"command": ["gpasswd", "-d", "alice", "sftp_customer_a_upload"]}


def test_audit_logger_appends_user_creation_events(session: Session) -> None:
    logger = AuditLogger(AuditEventStore(AuditEventRepository(session)))

    logger.user_creation_planned(actor="admin", username="alice", dry_run=True)
    logger.user_creation_executed(
        actor="worker",
        username="alice",
        dry_run=False,
        result="succeeded",
        command=("useradd", "--shell", "/sbin/nologin", "--no-create-home", "alice"),
    )
    session.commit()

    events = AuditEventRepository(session).list()
    assert [event.action for event in events] == [
        "user_creation_planned",
        "user_creation_executed",
    ]
    assert events[0].target_type == "user"
    assert events[0].target_id == "alice"
    assert events[0].metadata_json == {"dry_run": True}
    assert events[1].details == {
        "command": ["useradd", "--shell", "/sbin/nologin", "--no-create-home", "alice"]
    }


def test_audit_logger_appends_acl_update_events(session: Session) -> None:
    logger = AuditLogger(AuditEventStore(AuditEventRepository(session)))

    logger.acl_update_planned(
        actor="admin",
        path="/tmp/sftp-manager-test/inbound",
        group_name="sftp_customer_a_upload",
        permissions="rwx",
        dry_run=True,
    )
    logger.acl_update_executed(
        actor="worker",
        path="/tmp/sftp-manager-test/inbound",
        group_name="sftp_customer_a_upload",
        permissions="rwx",
        dry_run=False,
        result="succeeded",
        command=("setfacl", "-m", "g:sftp_customer_a_upload:rwx", "/tmp/sftp-manager-test/inbound"),
    )
    session.commit()

    events = AuditEventRepository(session).list()
    assert [event.action for event in events] == ["acl_update_planned", "acl_update_executed"]
    assert events[0].target_type == "acl"
    assert events[0].target_id == "/tmp/sftp-manager-test/inbound:access:sftp_customer_a_upload"
    assert events[0].message == "Access ACL update planned: sftp_customer_a_upload:rwx on /tmp/sftp-manager-test/inbound"
    assert events[0].metadata_json == {
        "dry_run": True,
        "path": "/tmp/sftp-manager-test/inbound",
        "group_name": "sftp_customer_a_upload",
        "permissions": "rwx",
        "acl_kind": "access",
    }
    assert events[1].message == "Access ACL update succeeded: sftp_customer_a_upload:rwx on /tmp/sftp-manager-test/inbound"
    assert events[1].details == {
        "command": ["setfacl", "-m", "g:sftp_customer_a_upload:rwx", "/tmp/sftp-manager-test/inbound"]
    }


def test_audit_logger_distinguishes_default_acl_update_events(session: Session) -> None:
    logger = AuditLogger(AuditEventStore(AuditEventRepository(session)))

    logger.acl_update_planned(
        actor="admin",
        path="/tmp/sftp-manager-test/inbound",
        group_name="sftp_customer_a_upload",
        permissions="rwx",
        dry_run=True,
        acl_kind="default",
    )
    logger.acl_update_executed(
        actor="worker",
        path="/tmp/sftp-manager-test/inbound",
        group_name="sftp_customer_a_upload",
        permissions="rwx",
        dry_run=True,
        result="planned",
        command=("setfacl", "-d", "-m", "g:sftp_customer_a_upload:rwx", "/tmp/sftp-manager-test/inbound"),
        acl_kind="default",
    )
    session.commit()

    events = AuditEventRepository(session).list()
    assert events[0].target_id == "/tmp/sftp-manager-test/inbound:default:sftp_customer_a_upload"
    assert events[0].message == "Default ACL update planned: sftp_customer_a_upload:rwx on /tmp/sftp-manager-test/inbound"
    assert events[0].metadata_json["acl_kind"] == "default"
    assert events[1].message == "Default ACL update planned: sftp_customer_a_upload:rwx on /tmp/sftp-manager-test/inbound"
    assert events[1].details == {
        "command": ["setfacl", "-d", "-m", "g:sftp_customer_a_upload:rwx", "/tmp/sftp-manager-test/inbound"]
    }


def test_audit_event_repository_is_append_only_surface() -> None:
    public_methods = {
        name
        for name in dir(AuditEventRepository)
        if not name.startswith("_") and callable(getattr(AuditEventRepository, name))
    }

    assert "create" in public_methods
    assert "list" in public_methods
    assert "list_for_target" in public_methods
    assert "delete" not in public_methods
    assert "update" not in public_methods
