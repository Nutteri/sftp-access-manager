from datetime import datetime, timedelta
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.database.models import (
    AuditEvent, DbPrincipalType, EndUserRoot, Entitlement, InboundAuthorizedKey, Job, JobAction, Principal, User, WorkerSlot,
)
from sftp_access_manager.database.models.ssh_key import PortalCredential
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.linux import acceptance as linux
from sftp_access_manager.runtime import acceptance
from sftp_access_manager.runtime.install_plan import Site
from sftp_access_manager.runtime.profiles import ApiProfile, WorkerProfile
from sftp_access_manager.runtime.scheduler import Schedule
from tests.unit.test_admin_management_api import factory

ROOT = "/sftp/a"
SITE = Site(database_host="db.test", database_admin="deployer", management_host="manager.test",
            portal_host="sftp.test", roots=(ROOT, "/sftp/b"), worker_root=ROOT)
WORKER = WorkerProfile.model_validate_json(json.dumps({
    "database_host": SITE.database_host, "managed_root": ROOT, "managed_host": True,
    "real_execution_enabled": True, "enforce_expiry": True,
    "capabilities": ["authorized_keys_sync", "authorized_keys_remove", "acl_remove_access", "acl_remove_default"],
}))


def test_profiles_require_matching_scopes_and_active_expiry() -> None:
    api = ApiProfile(database_host=SITE.database_host, public_origin="https://manager.test",
                     portal_host=SITE.portal_host, enable_real_inventory=True)
    schedule = Schedule(database_host=SITE.database_host, managed_root=ROOT, process_expiry=True, enforce_expiry=True)
    acceptance.check_profiles(SITE, api, WORKER, WORKER, schedule)
    for change in ({"managed_root": "/sftp/b"}, {"process_expiry": False}, {"enforce_expiry": False}, {"database_host": "wrong"}):
        with pytest.raises(ValueError):
            acceptance.check_profiles(SITE, api, WORKER, WORKER, schedule.model_copy(update=change))
    with pytest.raises(ValueError):
        acceptance.check_profiles(SITE, api, WORKER, WORKER.model_copy(update={"capabilities": ()}), schedule)


def test_key_checks_reject_unexpected_contents_and_label(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("account", "verify_effective"):
        monkeypatch.setattr(linux, name, Mock())
    monkeypatch.setattr(linux, "protected_path", Mock(return_value=SimpleNamespace(st_mode=0o644, st_gid=0)))
    monkeypatch.setattr(linux, "checked", Mock(return_value="system_u:object_r:ssh_home_t:s0"))
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    monkeypatch.setattr(linux, "protected_text", Mock(return_value=key))
    linux.check_account(Mock(), HostRoot(ROOT), "alice", {key})
    with pytest.raises(ValueError, match="mismatch"):
        linux.check_account(Mock(), HostRoot(ROOT), "alice", set())
    monkeypatch.setattr(linux, "checked", Mock(return_value="system_u:object_r:var_lib_t:s0"))
    with pytest.raises(ValueError, match="label"):
        linux.check_account(Mock(), HostRoot(ROOT), "alice", {key})


def test_failed_collection_never_discloses_secrets(monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.argv", ["acceptance"])
    monkeypatch.setattr(acceptance, "installation_environment", Mock(side_effect=RuntimeError("secret")))
    assert acceptance.main() == 1
    output = capsys.readouterr().out
    assert "secret" not in output
    assert not json.loads(output)["automated_checks_passed"]


def test_secondary_profiles_are_bound_to_root(monkeypatch: pytest.MonkeyPatch) -> None:
    peer = HostRoot("/sftp/b")
    schedule = Schedule(database_host=SITE.database_host, managed_root=ROOT, process_expiry=True, enforce_expiry=True)
    data = {role: model.model_copy(update={"managed_root": peer.path}).model_dump_json()
            for role, model in (("worker", WORKER), ("host", WORKER), ("scheduler", schedule))}

    def read(path: str) -> str:
        assert path.endswith("/" + peer.group + ".json")
        return data[path.split("/")[-2]]

    monkeypatch.setattr(acceptance, "secure_input", read)
    assert acceptance.instance_profile(SITE, peer, WORKER, schedule).managed_root == peer.path
    data["host"] = WORKER.model_dump_json()
    with pytest.raises(ValueError, match="scope"):
        acceptance.instance_profile(SITE, peer, WORKER, schedule)


NOW = datetime(2026, 12, 16, 10)
CLEAN = {
    "entitlements": {"expired": 0}, "credentials": {"expired": 0}, "grants": {"expired": 0},
    "drift": {"findings": 0, "queued": 0, "duplicates": 0, "manual": 0, "queue_enabled": False, "job_id": None},
    "findings": {"differences": 0, "incomplete": 0},
}


def populate(db: Session, root: str, *, fault: str = "") -> dict[str, AuditEvent]:
    bind_worker(db, root)
    rid = db.info["root_id"]
    db.add(WorkerSlot(root_id=rid, instance="test", heartbeat_at=NOW, state="idle"))
    events = {phase: AuditEvent(actor="scheduler", action="scheduled_" + phase, target_type="managed_root",
                                target_id=rid, timestamp=NOW, result="success", metadata_json=data)
              for phase, data in CLEAN.items()}
    db.add_all(events.values())
    user = User(username="pilot" + root[-1])
    db.add(user)
    db.flush()
    person = Principal(username="owner" + root[-1], principal_type=DbPrincipalType.END_USER)
    db.add(person)
    db.flush()
    actor = person.id
    db.add(EndUserRoot(principal_id=actor, root_id=rid))
    db.flush()
    grant = Entitlement(target_id=user.id, principal_id=actor, created_by_id=actor, target_name=user.username)
    db.add(grant)
    db.flush()

    def applied(kind: str, minutes: int, *, evidence_fault: str = "", **payload: str) -> str:
        job = Job(kind="reconcile", payload={"managed_root": root, **payload}, status="succeeded", dry_run=False)
        db.add(job)
        db.flush()
        parameters: dict[str, object] = {"path": root + "/canary"}
        if "key_id" in payload:
            material = {"public_key": key.public_key, "fingerprint": key.fingerprint}
            parameters = {"target_user": user.username}
            parameters.update({"desired_keys": [material]} if kind == "sync_authorized_keys" else material)
        # Seed inconsistent historical evidence before execution history becomes immutable.
        if evidence_fault == "wrong_key" and kind == "remove_authorized_key":
            parameters["fingerprint"] = "wrong"
        approved = not (evidence_fault == "approval" and kind == "sync_authorized_keys")
        db.add(JobAction(job_id=job.id, action_index=0, action_kind=kind, canonical_action_kind=kind,
                         approved=approved, approved_by="portal-removal-policy" if minutes == 1 else "reviewer",
                         applied_at=NOW - timedelta(minutes=minutes), apply_status="applied", execution_attempts=1,
                         action={"parameters": parameters}, planned_action_hash="example"))
        return job.id

    for origin in ("generated", "imported"):
        key = InboundAuthorizedKey(entitlement_id=grant.id, user_id=user.id, enabled=False,
                                   fingerprint=user.username + origin, public_key=origin)
        db.add(key)
        db.flush()
        data = dict(operation="portal_key", key_id=key.id, user_id=user.id, entitlement_id=grant.id)
        evidence_fault = fault if origin == "generated" else ""
        install = applied("sync_authorized_keys", 5, evidence_fault=evidence_fault, **data)
        remove = applied("remove_authorized_key", 1, evidence_fault=evidence_fault, personal_removal="revocation", **data)
        db.add(PortalCredential(origin=origin, key_id=key.id, root_id=rid, job_id=install, removal_job_id=remove,
                                host="test", port=22, issued_at=NOW - timedelta(minutes=6),
                                downloaded_at=NOW - timedelta(minutes=4) if origin == "generated" else None,
                                revoked_at=NOW - timedelta(minutes=2), expires_at=NOW + timedelta(days=1)))
    repair = applied("create_directory", 3, workflow="finding_repair", finding_id=rid)
    for name, age, details in (("opened", 6, {}), ("resolved", 2, dict(job_id=repair, outcome="verified", state="resolved"))):
        db.add(AuditEvent(actor="scheduler", action="finding." + name, target_type="finding", target_id=rid,
                          timestamp=NOW - timedelta(minutes=age), result="success",
                          details={"resource_id": rid, "resource_name": root + "/canary", "property": "Directory", "coverage": "fresh", "rule": "drift", **details}))
    db.flush()
    return events


@pytest.mark.parametrize("phase", CLEAN)
@pytest.mark.parametrize("fault", ["absent", "failed", "future", "stale", "malformed", "later_failure"])
def test_schedule(factory: sessionmaker[Session], phase: str, fault: str) -> None:
    with factory.begin() as db:
        event = populate(db, ROOT)[phase]
        if fault == "absent":
            db.delete(event)
        elif fault == "failed":
            event.result = "failed"
        elif fault == "malformed":
            event.metadata_json = dict.fromkeys(CLEAN[phase], False)
        elif fault == "later_failure":
            event.timestamp = NOW - timedelta(seconds=1)
            db.add(AuditEvent(actor="scheduler", action=event.action, target_type="managed_root",
                              target_id=event.target_id, timestamp=NOW, result="failed"))
        else:
            event.timestamp = NOW + timedelta(seconds=1 if fault == "future" else -901)
        db.flush()
        with pytest.raises(ValueError, match="scheduler evidence for " + phase):
            acceptance.check_progress(db, NOW, WORKER)


def test_two_roots(factory: sessionmaker[Session]) -> None:
    for root in (ROOT, "/sftp/b"):
        with factory.begin() as db:
            bind_worker(db, root)
            with pytest.raises(ValueError, match="worker"):
                acceptance.check_progress(db, NOW, WORKER)
            events = populate(db, root)
            acceptance.check_progress(db, NOW, WORKER)
            if root != ROOT:
                events["findings"].metadata_json = {"differences": 0, "incomplete": 1}
                db.flush()
                with pytest.raises(ValueError, match="scheduler"):
                    acceptance.check_progress(db, NOW, WORKER)
    with factory() as db:
        bind_worker(db, ROOT)
        acceptance.check_progress(db, NOW, WORKER)


@pytest.mark.parametrize("fault,reason", [
    ("generated", "lifecycle"), ("imported", "lifecycle"), ("inactive", "lifecycle"),
    ("approval", "lifecycle"), ("wrong_key", "lifecycle"), ("queue", "queue"), ("empty_scan", "verified"),
    ("dirty", "scheduler"), ("heartbeat", "worker"), ("unrelated", "lifecycle"),
])
def test_incomplete(factory: sessionmaker[Session], fault: str, reason: str) -> None:
    with factory.begin() as db:
        events = populate(db, ROOT, fault=fault)
        if fault in {"generated", "imported"}:
            row = db.scalars(select(PortalCredential).where(PortalCredential.origin == fault)).one()
            row.downloaded_at = NOW if fault == "imported" else None
        elif fault == "inactive":
            db.scalars(select(User)).one().enabled = False
        elif fault == "queue":
            db.add(Job(kind="reconcile", dry_run=False, payload={"managed_root": ROOT}))
        elif fault == "dirty":
            events["drift"].metadata_json = {**CLEAN["drift"], "findings": 1}
        elif fault == "heartbeat":
            db.scalars(select(WorkerSlot)).one().heartbeat_at = NOW - timedelta(hours=1)
        elif fault == "unrelated":
            row = db.scalars(select(PortalCredential)).first()
            row.removal_job_id = row.job_id
        elif fault == "empty_scan":
            db.scalars(select(AuditEvent).where(AuditEvent.action == "finding.opened")).one().actor = "admin"
        db.flush()
        with pytest.raises(ValueError, match=reason):
            acceptance.check_progress(db, NOW, WORKER)
