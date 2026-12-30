"""A failed expiry observation may outlive its reviewed target."""
from datetime import timedelta
from unittest.mock import Mock

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.findings import ingest
from sftp_access_manager.core.health import Check, compare, record, summarize
from sftp_access_manager.database.models import AuditEvent, Finding, FindingEvent, Job, JobAction, User
from tests.unit.test_admin_management_api import factory
from tests.unit.test_key_retirement import AT, NAME, NOW, ROOT, setup


@pytest.mark.parametrize("case", [
    "verified", "no_observation", "name", "uid", "unavailable", "empty", "wrong_root",
    "failed", "unreviewed", "wrong_uid", "early_scan", "late_disable", "other_property",
    "unblocked", "revision", "missing_disable", "extra", "missing_deletion", "wrong_scope", "recreated",
])
def test_account_retirement(factory: sessionmaker[Session], case: str) -> None:
    with factory.begin() as db:
        service, _, deletion, _ = setup(db)
        prop = "Account" if case == "other_property" else "Login blocked"
        check = Check("account", "target", NAME, "owner", prop, "host expiry", ("blocked",), "v")
        observed = NOW - timedelta(minutes=3)
        row = compare(check, record(check, None, None, observed), observed)
        ingest(db, summarize(ROOT, [row], observed), None)
        item = db.scalars(select(Finding).where(Finding.rule == "coverage")).one()
        job = Job(kind="reconcile", status="succeeded", dry_run=False, payload=dict(
            user_id="target", username=NAME, managed_root=ROOT, operation="disable_user"))
        db.add(job)
        db.flush()
        count = 0 if case == "missing_disable" else 2 if case == "extra" else 1
        for index in range(count):
            db.add(JobAction(job_id=job.id, action_index=index, action_kind="disable_user",
                             canonical_action_kind="disable_user", managed_root=ROOT, resource_scope=ROOT,
                             planned_action_hash="a"*64, approved=True, approved_by="review",
                             approved_at=AT-timedelta(minutes=5), apply_status="applied", execution_attempts=1,
                             applied_at=AT-timedelta(minutes=2 if case == "late_disable" else 4),
                             applied_by="worker", action=dict(kind="disable_user", parameters=dict(
                                 resource_scope=ROOT, username=NAME, user_id="target",
                                 uid=9999 if case == "wrong_uid" else 1234))))
        event = AuditEvent(actor="host-expiry", action="login_expiry_observed", target_type="user",
                           target_id="target", timestamp=AT-timedelta(minutes=2),
                           result="unblocked" if case == "unblocked" else "blocked",
                           metadata_json=dict(uid=1234, revision="old" if case == "revision" else "v"))
        if case != "no_observation":
            db.add(event)
        if case == "name":
            service.get_inventory_users.return_value.append(Mock(username=NAME, uid=2222))
        elif case == "uid":
            service.get_inventory_users.return_value.append(Mock(username="other", uid=1234))
        elif case == "empty":
            service.get_inventory_users.return_value = []
        elif case == "unavailable":
            service.get_inventory_users.side_effect = OSError()
        elif case == "wrong_root":
            service.managed_root = "/sftp/b"
        elif case == "wrong_scope":
            deletion.resource_scope = "/sftp/b"
        elif case == "unreviewed":
            deletion.approved = False
        elif case == "failed":
            deletion.apply_status = "failed"
        elif case == "missing_deletion":
            db.delete(deletion)
        elif case == "recreated":
            db.add(User(username=NAME))
        db.flush()
        for _ in range(2):
            ingest(db, summarize(ROOT, [], observed if case == "early_scan" else NOW), None, service)
            db.flush()
        accepted = case in {"verified", "no_observation"}
        assert item.state == ("resolved" if accepted else "open")
        assert (item.active_key is None) == accepted
        assert item.comparison["coverage"] == "failed"
        audits = list(db.scalars(select(AuditEvent).where(AuditEvent.target_id == item.id,
                                                         AuditEvent.action == "finding.resolved")))
        events = list(db.scalars(select(FindingEvent).where(FindingEvent.finding_id == item.id,
                                                           FindingEvent.action == "resolved")))
        assert len(audits) == len(events) == int(accepted)
        for entry in [*audits, *events]:
            assert entry.details["outcome"] == "account_coverage_retirement_verified"
            assert entry.details["disable_job_id"] == job.id
            assert entry.details["job_id"] == deletion.job_id
            assert entry.details["retired_uid"] == 1234
            assert entry.details["expiry_observation_id"] == event.id
