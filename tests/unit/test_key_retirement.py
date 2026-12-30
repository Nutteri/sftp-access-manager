"""An out-of-scope key finding needs both execution evidence and a live host check."""
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.application_services import ReadOnlyManagementError, ReadOnlyManagementService
from sftp_access_manager.core.findings import ingest
from sftp_access_manager.core.health import Check, compare, record, summarize
from sftp_access_manager.core.health_inventory import fingerprint
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.database.models import AuditEvent, EndUserRoot, Entitlement, Finding, FindingEvent, Job, JobAction, User
from sftp_access_manager.identity.boundary import bind_worker
from tests.unit.test_admin_management_api import factory

ROOT = "/sftp/a"
KEY = "ssh-ed25519 YWJj"
RETAINED = fingerprint("ssh-ed25519 YWJk")
NAME = "recipient"
NOW = datetime.now(UTC)
AT = NOW.replace(tzinfo=None)


def setup(db: Session, desired: tuple[str, ...] = (),
          observed: tuple[str, ...] | None = None) -> tuple[Mock, JobAction, JobAction, Entitlement]:
    bind_worker(db, ROOT)
    db.add_all(EndUserRoot(principal_id=p, root_id=db.info["root_id"]) for p in ("person", "other"))
    db.flush()
    rows = []
    for kind, identifier, prop in (("account", "target", "Authorized keys"),
                                    ("end user", "person", "Keys for recipient")):
        check = Check(kind, identifier, NAME if kind == "account" else "alice", "Root administrators",
                      prop, "authorized_keys", desired, "version")
        keys = observed if observed is not None else tuple(sorted((*desired, fingerprint(KEY))))
        evidence = record(check, None, keys, NOW - timedelta(minutes=5))
        rows.append(compare(check, evidence, NOW))
    ingest(db, summarize(ROOT, rows, NOW), None)

    def action(kind: str, offset: int, parameters: dict[str, object]) -> JobAction:
        deletion = kind == "delete_user"
        payload = dict(user_id="target", username=NAME, managed_root=ROOT, entitlement_id="grant",
                       operation="delete_user" if deletion else "entitlement_revocation")
        job = Job(kind="reconcile", status="succeeded", dry_run=False, payload=payload)
        db.add(job)
        db.flush()
        item = JobAction(job_id=job.id, action_index=0, action_kind=kind, canonical_action_kind=kind,
                         managed_root=ROOT, resource_scope=ROOT, planned_action_hash="a" * 64,
                         action=dict(kind=kind, parameters=dict(parameters, resource_scope=ROOT)),
                         approved=deletion, approved_by="reviewer" if deletion else None,
                         approved_at=AT - timedelta(minutes=2) if deletion else None, apply_status="applied", execution_attempts=1,
                         applied_at=AT - timedelta(minutes=offset), applied_by="worker")
        db.add(item)
        return item

    removal = action("remove_authorized_key", 3, dict(target_user=NAME, public_key=KEY, fingerprint=fingerprint(KEY)))
    deletion = action("delete_user", 1, dict(user_id="target", username=NAME, uid=1234))
    grant = Entitlement(id="grant", principal_id="person", target_name=NAME, created_by_id="owner",
                        disabled_at=AT - timedelta(minutes=4), removal_job_id=removal.job_id)
    db.add(grant)
    db.flush()
    service = Mock(spec=ReadOnlyManagementService)
    service.settings = Mock(managed_host=True)
    service.managed_root = ROOT
    service.get_inventory_users.return_value = [Mock(username="root", uid=0)]
    keys = HostRoot(ROOT).keys
    service.health_metadata.side_effect = lambda path: Mock(path=keys, file_type="directory") if path == keys else None
    return service, removal, deletion, grant


def test_shared_account_only_requires_removal_of_surplus_keys(factory: sessionmaker[Session]) -> None:
    with factory.begin() as db:
        service, removal, deletion, _ = setup(db, (RETAINED,))
        for _ in range(2):
            report = summarize(ROOT, [], NOW)
            ingest(db, report, None, service)
            assert report.active_findings == 1
        account, = db.scalars(select(Finding).where(Finding.state == "resolved"))
        assert account.comparison["kind"] == "account"
        assert account.comparison["desired"] == [RETAINED]
        assert len(account.comparison["evidence"]["observed"]) == 2
        for model in (FindingEvent, AuditEvent):
            event, = [e for e in db.scalars(select(model)) if e.details.get("outcome") == "key_retirement_verified"]
            assert event.details["removal_jobs"] == [removal.job_id]
            assert event.details["job_id"] == deletion.job_id


@pytest.mark.parametrize("desired,observed", [
    ((RETAINED,), (fingerprint(KEY),)),  # missing and extra
    ((RETAINED,), (RETAINED, fingerprint(KEY), fingerprint("ssh-ed25519 YWJl"))),
    ((fingerprint(KEY),), (RETAINED, fingerprint(KEY))),  # removal for the expected key
    ((RETAINED, RETAINED), (RETAINED, fingerprint(KEY))),
    ((RETAINED,), (RETAINED, RETAINED, fingerprint(KEY))),
    (("invalid",), ("invalid", fingerprint(KEY))),
])
def test_ambiguous_shared_evidence_stays_open(factory: sessionmaker[Session], desired: tuple[str, ...],
                                             observed: tuple[str, ...]) -> None:
    with factory.begin() as db:
        service, _, _, _ = setup(db, desired, observed)
        report = summarize(ROOT, [], NOW)
        ingest(db, report, None, service)
        assert report.active_findings == 2


def test_confirmed_retirement_is_audited_once(factory: sessionmaker[Session]) -> None:
    with factory.begin() as db:
        service, removal, deletion, _ = setup(db)
        for _ in range(2):
            report = summarize(ROOT, [], NOW)
            ingest(db, report, None, service)
            assert report.active_findings == 0
        for model in (FindingEvent, AuditEvent):
            events = [e for e in db.scalars(select(model)) if e.details.get("outcome") == "key_retirement_verified"]
            assert len(events) == 2
            assert all(e.details["job_id"] == deletion.job_id and e.details["removal_jobs"] == [removal.job_id]
                       and e.details["retired_uid"] == 1234 for e in events)
        for finding in db.scalars(select(Finding)):
            assert finding.verified_at == finding.resolved_at and finding.state == "resolved"
            assert finding.comparison["difference"] is True


@pytest.mark.parametrize("case", ["missing", "unreadable", "name", "uid", "file", "parent", "wrong_root",
                                 "dry_run", "failed", "early", "late", "wrong_key", "target", "unapproved",
                                 "live_assignment", "recreated", "pending", "no_service", "wrong_job",
                                 "additional_key", "partial", "wrong_uid", "no_reviewer", "old_scan",
                                 "inconsistent_snapshot"])
@pytest.mark.parametrize("desired", [(), (RETAINED,)])
def test_insufficient_evidence_stays_open(factory: sessionmaker[Session], case: str,
                                         desired: tuple[str, ...]) -> None:
    with factory.begin() as db:
        service, removal, deletion, grant = setup(db, desired)
        if case == "missing":
            service.get_inventory_users.return_value = []
        elif case == "unreadable":
            service.health_metadata.side_effect = ReadOnlyManagementError("denied")
        elif case in ("name", "uid"):
            service.get_inventory_users.return_value.append(
                Mock(username=NAME if case == "name" else "other", uid=1234 if case == "uid" else 1235))
        elif case == "file":
            service.health_metadata.side_effect = lambda path: Mock(path=path, file_type="directory")
        elif case == "parent":
            service.health_metadata.side_effect = lambda path: None
        elif case == "wrong_root":
            service.managed_root = "/sftp/b"
        elif case == "dry_run":
            db.get_one(Job, deletion.job_id).dry_run = True
        elif case == "failed":
            removal.apply_status = "failed"
        elif case == "early":
            removal.applied_at = AT - timedelta(minutes=6)
        elif case == "late":
            removal.applied_at = AT
        elif case == "wrong_key":
            removal.action = dict(kind=removal.action_kind, parameters=dict(
                public_key="ssh-ed25519 YWJk", target_user=NAME, resource_scope=ROOT, fingerprint=fingerprint(KEY)))
        elif case == "target":
            job = db.get_one(Job, removal.job_id)
            job.payload = dict(job.payload, user_id="old")
        elif case == "unapproved":
            deletion.approved = False
        elif case == "live_assignment":
            grant.disabled_at = None
        elif case == "recreated":
            db.add(User(username=NAME))
        elif case == "pending":
            for finding in db.scalars(select(Finding)):
                finding.state = "executing"
        elif case in ("additional_key", "partial", "inconsistent_snapshot"):
            for finding in db.scalars(select(Finding)):
                data = dict(finding.comparison)
                if case == "additional_key":
                    data["evidence"] = dict(data["evidence"], observed=[*desired, fingerprint(KEY), "SHA256:unknown"])
                elif case == "inconsistent_snapshot":
                    data["evidence"] = dict(data["evidence"], previous_desired=[] if desired else [RETAINED])
                else:
                    data["coverage"] = "partial"
                finding.comparison = data
        elif case == "wrong_uid":
            deletion.action = dict(kind="delete_user", parameters=dict(
                username=NAME, user_id="target", resource_scope=ROOT, uid=0))
        elif case == "no_reviewer":
            deletion.approved_by = None
        elif case == "wrong_job":
            grant.removal_job_id = deletion.job_id
        db.flush()
        report = summarize(ROOT, [], NOW)
        if case == "old_scan":
            report.evaluated_at = NOW - timedelta(minutes=2)
        ingest(db, report, None, None if case == "no_service" else service)
        assert report.active_findings == 2 and report.status == "incomplete"


def test_personal_finding_requires_same_principal(factory: sessionmaker[Session]) -> None:
    with factory.begin() as db:
        service, _, _, grant = setup(db)
        grant.principal_id = "other"
        db.flush()
        report = summarize(ROOT, [], NOW)
        ingest(db, report, None, service)
        remaining, = db.scalars(select(Finding).where(Finding.active_key.is_not(None)))
        assert remaining.comparison["kind"] == "end user"
