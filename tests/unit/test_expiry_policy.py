"""Exercise scheduler-to-worker authority separately from manual approvals."""
from datetime import UTC, timedelta
from unittest.mock import Mock

import pytest
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.apply import deserialize_planned_action
from sftp_access_manager.core.execution_policy import ExecutionCapability as Cap
from sftp_access_manager.core.expiry_policy import authorized
from sftp_access_manager.database.models import (
    EndUserRoot, Entitlement, Folder, InboundAuthorizedKey, Job, JobAction, PermissionGrant, Principal, Role, User,
)
from sftp_access_manager.database.models.enums import DbPermission, DbPrincipalType
from sftp_access_manager.database.models.ssh_key import PortalCredential
from sftp_access_manager.identity.auth import now
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.linux.inventory import PosixAclEntry
from sftp_access_manager.runtime import scheduler
from sftp_access_manager.runtime.profiles import WorkerProfile
from sftp_access_manager.worker.queue import eligible
from sftp_access_manager.worker.scheduled import Scan
from tests.unit.test_admin_management_api import factory

ROOT = "/sftp/a"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def populate(db: Session, root: str, suffix: str, name: str, public: str, fingerprint: str) -> None:
    bind_worker(db, root)
    person = Principal(username="human" + suffix, principal_type=DbPrincipalType.END_USER)
    user = User(username=name)
    job = Job(kind="reconcile", status="succeeded", dry_run=False, payload={"managed_root": root})
    role = Role(name="test" + suffix, linux_group="sftp_s10" + suffix)
    folder = Folder(path=root + "/expiry", owner="sftpm-worker", group="sftpm-worker", mode=0o750)
    db.add_all([person, user, job, role, folder])
    db.flush()
    db.add(EndUserRoot(principal_id=person.id, root_id=db.info["root_id"]))
    db.flush()
    due = now() - timedelta(minutes=1)
    grant = Entitlement(principal_id=person.id, target_id=user.id, target_name=name, created_by_id=person.id,
                        expires_at=due if suffix == "a" else None)
    db.add(grant)
    db.flush()
    key = InboundAuthorizedKey(user_id=user.id, entitlement_id=grant.id, public_key=public,
                               fingerprint=fingerprint, label="personal")
    db.add(key)
    db.flush()
    db.add(PortalCredential(key_id=key.id, host="test.invalid", port=22, job_id=job.id, sealed=b"fixture",
                            issued_at=due - timedelta(days=1), expires_at=due))
    db.add(PermissionGrant(role_id=role.id, folder_id=folder.id, permission=DbPermission.READ,
                           scheduled_by="reviewer", schedule_reason="test", expires_at=due.replace(tzinfo=UTC)))
    db.flush()


@pytest.mark.parametrize("suffix", ["a", "b"])
def test_expiry_authority(factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch, suffix: str) -> None:
    with factory.begin() as db:
        populate(db, ROOT, suffix, "target", KEY, "test")
    profile = scheduler.Schedule(database_host="test", managed_root=ROOT, process_expiry=True, enforce_expiry=True)
    settings = profile.settings(SecretStr("test"))
    monkeypatch.setattr(scheduler, "scan", Mock(return_value=Scan(0, 0, 0, 0, None)))
    inventory = Mock(side_effect=PermissionError)
    monkeypatch.setattr(ReadOnlyManagementService, "grant_inventory", inventory)
    assert scheduler.run(factory, profile, settings) == 1
    inventory.side_effect = None
    inventory.return_value = tuple(PosixAclEntry(ROOT + "/expiry", "group", "sftp_s10" + suffix, "r-x", default)
                                   for default in (False, True))
    for _ in range(2):
        assert scheduler.run(factory, profile, settings) == 0
    with factory.begin() as db:
        bind_worker(db, "/sftp/b")
        assert eligible(db, enforce_expiry=True) is None
    with factory.begin() as db:
        bind_worker(db, ROOT)
        assert eligible(db) is None
        assert eligible(db, enforce_expiry=True)
        actions = list(db.scalars(select(JobAction)))
        assert len(actions) == 3
        for record in actions:
            action = deserialize_planned_action(record.action)
            assert authorized(db, record, action)
            job = db.get(Job, record.job_id)
            assert job
            payload = job.payload
            job.payload = {k: v for k, v in payload.items() if k != "expiry_policy"}
            assert not authorized(db, record, action)
            job.payload = payload
            record.execution_attempts = 1
            assert not authorized(db, record, action)
            record.execution_attempts = 0
            record.managed_root = "/sftp/b"
            assert not authorized(db, record, action)
            record.managed_root = ROOT
        credential = db.scalars(select(PortalCredential)).one()
        assert credential.sealed is None and credential.revoked_at
        grant = db.scalars(select(Entitlement)).one()
        assert bool(grant.disabled_at) == (suffix == "a")
        key_row = next(row for row in actions if row.action_kind == "remove_authorized_key")
        grant.expires_at = credential.expires_at = now() + timedelta(days=1)
        assert not authorized(db, key_row, deserialize_planned_action(key_row.action))


def test_expiry_requires_explicit_capabilities() -> None:
    with pytest.raises(ValueError):
        scheduler.Schedule(database_host="test", managed_root=ROOT, enforce_expiry=True)
    with pytest.raises(ValueError):
        WorkerProfile(database_host="test", managed_root=ROOT, managed_host=True, real_execution_enabled=True,
                      enforce_expiry=True, capabilities=(Cap.AUTHORIZED_KEYS_REMOVE,))
