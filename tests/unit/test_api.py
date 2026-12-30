"""API tests for the initial management surface."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
import asyncio
from collections.abc import Sequence
import subprocess
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sftp_access_manager.api.app import read_only_management_service
from sftp_access_manager.core.grant_batch import expire_due
from sftp_access_manager.database.repositories import PermissionGrantRepository
from tests.authorized_app import DEVELOPMENT_PRINCIPAL_HEADER, create_app
from sftp_access_manager.config.settings import Settings
from sftp_access_manager.core.apply import ApplyService
from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.models import (
    Folder,
    InboundAuthorizedKey,
    JobAction,
    PermissionGrant,
    Role,
    ServiceAccountIdentityKey,
    User,
    user_roles,
)
from sftp_access_manager.database.repositories import (
    AdministrativePermissionRepository,
    AdministrativeRoleAssignmentRepository,
    AdministrativeRoleRepository,
    AdministrativeScopeRepository,
    AuditEventRepository,
    JobActionRepository,
    JobRepository,
    PrincipalRepository,
)
from sftp_access_manager.linux import executor
from sftp_access_manager.linux.executor import CommandResult
from sftp_access_manager.rbac import permissions
from sftp_access_manager.worker.apply import WorkerApplyService
from sftp_access_manager.core.execution_policy import ExecutionPolicy, ExecutionPolicyMode, ExecutionCapability

PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEapikeymaterial1234567890"
SECOND_PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEapikeymaterialabcdef"


class RetirementExecutor:
    enable_real_execution = True

    def account_expiry_days(self, username: str) -> int | None:
        from datetime import date
        assert username == "alice"
        if self.expired:
            return 1
        return None if self.expiry_text == "never" else (date(2099, 1, 2) - date(1970, 1, 1)).days

    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []
        self.expired = False
        self.expiry_text = "never"
        self.deleted = False
        self.uid = 1001

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        output = ""
        if command in (("getent", "passwd", "alice"), ("getent", "-s", "files", "passwd", "alice")):
            if self.deleted:
                raise executor.CommandFailedError(CommandResult(command, 2, "", "", False))
            output = f"alice:x:{self.uid}:1001:Alice:/home/alice:/sbin/nologin"
        elif command == ("usermod", "--expiredate", "1970-01-02", "--", "alice"):
            self.expired = True
        elif command == ("usermod", "--expiredate", "2099-01-02", "--", "alice"):
            self.expired = False
            self.expiry_text = "Jan 02, 2099"
        elif command == ("usermod", "--expiredate", "-1", "--", "alice"):
            self.expired = False
            self.expiry_text = "never"
        elif command == ("userdel", "--", "alice"):
            assert self.expired
            self.deleted = True
        else:
            raise AssertionError(command)
        return CommandResult(command, 0, output, "", False)


def batch_setup(session_factory: sessionmaker[Session]) -> tuple[dict[str, str], list[str]]:
    with session_factory() as session:
        folder = Folder(path="/sftp/customer-a/inbound", owner="alice", group="upload", mode=0o750)
        role = Role(name="upload", linux_group="sftp_customer_a_upload")
        other = Role(name="reader", linux_group="sftp_reader")
        items = [PermissionGrant(folder=folder, role=role, permission=value) for value in ("write", "read")]
        items.append(PermissionGrant(folder=folder, role=other, permission="read"))
        session.add_all([*items, User(username="alice", roles=[role, other])])
        session.commit()
        ids = [g.id for g in items]
    rights = (permissions.EFFECTIVE_ACCESS_READ, permissions.GRANT_READ, permissions.GRANT_DISABLE,
              permissions.GRANT_ENABLE, permissions.JOB_CREATE, permissions.RECONCILE_PLAN_READ)
    return create_principal_with_admin_permissions(session_factory, username="manager", granted_permissions=rights), ids


def test_scoped_filesystem_check_and_history(inventory_client: TestClient, session_factory: sessionmaker[Session]) -> None:
    with session_factory() as session:
        folder = Folder(path="/sftp/customer-a/inbound", owner="alice", group="upload", mode=0o750)
        user = User(username="alice")
        session.add_all((user, folder))
        session.commit()
        path = f"/folders/{folder.id}/filesystem-access"
        check = f"{path}/{user.id}"
    rights = (permissions.EFFECTIVE_ACCESS_READ, permissions.FILESYSTEM_ACCESS_VERIFY)
    admin = create_principal_with_admin_permissions(session_factory, username="reviewer", granted_permissions=rights)
    limited = create_principal_with_admin_permissions(
        session_factory, username="limited", granted_permissions=rights, scope="/sftp/customer-b",
    )
    assert request(inventory_client, "POST", check, headers=limited).status_code == 403
    assert request(inventory_client, "GET", path, headers=limited).status_code == 403
    assert request(inventory_client, "GET", path, headers=admin).json() == []
    result = request(inventory_client, "POST", check, headers=admin)
    assert result.status_code == 200, result.text
    report = result.json()
    assert report["status"] == "unexpected_access" and report["job_id"] is None
    assert [op["observed"] for op in report["operations"]] == [True, True, False]
    assert request(inventory_client, "GET", path, headers=admin).json() == [report]
    with session_factory() as session:
        assert not JobRepository(session).list()
        event, = [e for e in AuditEventRepository(session).list() if e.action == "filesystem_access_verified"]
        assert event.actor == "reviewer"


def test_create_grant_with_expiry(inventory_client: TestClient, session_factory: sessionmaker[Session]) -> None:
    with session_factory() as session:
        folder = Folder(path="/sftp/customer-a/inbound", owner="alice", group="upload", mode=0o750)
        role = Role(name="upload", linux_group="sftp_customer_a_upload")
        session.add_all((folder, role))
        session.commit()
        data = {"role_id": role.id, "folder_id": folder.id, "permission": "read"}
    rights = (permissions.GRANT_CREATE, permissions.GRANT_DISABLE, permissions.JOB_CREATE, permissions.RECONCILE_PLAN_READ)
    headers = create_principal_with_admin_permissions(session_factory, username="manager", granted_permissions=rights)
    path = "/permission-grants"
    deadline = datetime.now(UTC) + timedelta(days=2)
    data["expires_at"] = deadline.isoformat()
    assert request(inventory_client, "POST", path, headers=headers, json=data).status_code == 422
    data["schedule_reason"] = "Temporary project"
    expired = {**data, "expires_at": "2000-01-01T10:00:00Z"}
    assert request(inventory_client, "POST", path, headers=headers, json=expired).status_code == 409
    created = request(inventory_client, "POST", path, headers=headers, json=data)
    assert created.status_code == 201
    assert datetime.fromisoformat(created.json()["expires_at"]) == deadline
    assert created.json()["scheduled_by"] == "manager"


def test_bulk_grant_revocation(inventory_client: TestClient, session_factory: sessionmaker[Session]) -> None:
    headers, ids = batch_setup(session_factory)
    route = "/grant-revocations"
    for invalid in ([], ids + ids, [""]):
        assert request(inventory_client, "POST", route + "/preview", headers=headers,
                       json={"grant_ids": invalid}).status_code == 422
    selection = {"grant_ids": ids}
    review = request(inventory_client, "POST", route + "/preview", headers=headers, json=selection).json()
    assert len(review["pairs"]) == 2
    assert all(p["members"][0]["impact"] == "lost" for p in review["pairs"])
    assert all(p["after"] is None for p in review["pairs"])
    body = {**selection, "reason": "Contract ended", "preview_token": review["preview_token"]}
    changed = request(inventory_client, "POST", route, headers=headers, json={**body, "grant_ids": ids[:2]})
    assert changed.status_code == 409
    with session_factory() as session:
        assert all(g.enabled for g in PermissionGrantRepository(session).list())
        assert not JobRepository(session).list()
    result = request(inventory_client, "POST", route, headers=headers, json=body)
    assert result.status_code == 200, result.text
    data = result.json()
    assert len(data["jobs"]) == 2
    assert all(j["payload"]["batch_id"] == data["batch_id"] for j in data["jobs"])
    with session_factory() as session:
        assert not any(g.enabled for g in PermissionGrantRepository(session).list())
        assert len([e for e in AuditEventRepository(session).list() if e.action == "grant_disable"]) == 3
        assert sorted(a.action_kind for a in JobActionRepository(session).list()) == ["remove_acl", "remove_default_acl"]


def test_bulk_scope_denial(inventory_client: TestClient, session_factory: sessionmaker[Session]) -> None:
    headers, ids = batch_setup(session_factory)
    with session_factory() as session:
        folder = Folder(path="/sftp/customer-b/inbound", owner="bob", group="upload", mode=0o750)
        extra = PermissionGrant(folder=folder, role=session.get(PermissionGrant, ids[0]).role, permission="write")
        session.add(extra)
        session.commit()
        ids.append(extra.id)
    for endpoint in ("/grant-revocations/preview", "/grant-revocations"):
        body: dict[str, object] = {"grant_ids": ids}
        if not endpoint.endswith("preview"):
            body.update(reason="Scope test", preview_token="0" * 64)
        assert request(inventory_client, "POST", endpoint, headers=headers, json=body).status_code == 403
    with session_factory() as session:
        assert all(g.enabled for g in PermissionGrantRepository(session).list())


def test_grant_schedule_and_expiry(inventory_client: TestClient, session_factory: sessionmaker[Session]) -> None:
    headers, ids = batch_setup(session_factory)
    route = "/grant-revocations"
    for stamp, code in (("2031-02-01T10:00:00", 422), ("2000-01-01T00:00:00Z", 409)):
        assert request(inventory_client, "POST", route + "/preview", headers=headers,
                       json={"grant_ids": ids, "expires_at": stamp}).status_code == code
    deadline = datetime.now(UTC) + timedelta(days=2)
    selection = {"grant_ids": ids[:2], "expires_at": deadline.isoformat()}
    review = request(inventory_client, "POST", route + "/preview", headers=headers, json=selection).json()
    assert review["pairs"][0]["members"][0]["after"] == "read"
    body = {**selection, "reason": "Temporary coverage", "preview_token": review["preview_token"]}
    changed = {**body, "expires_at": (deadline + timedelta(days=1)).isoformat()}
    assert request(inventory_client, "POST", route, headers=headers, json=changed).status_code == 409
    result = request(inventory_client, "POST", route, headers=headers, json=body)
    assert result.status_code == 200 and result.json()["jobs"] == []
    cancel = f"/permission-grants/{ids[1]}/cancel-expiry"
    assert request(inventory_client, "POST", cancel, headers=headers,
                   json={"expires_at": changed["expires_at"], "reason": "Extend"}).status_code == 409
    response = request(inventory_client, "POST", cancel, headers=headers,
                       json={"expires_at": deadline.isoformat(), "reason": "Keep read"})
    assert response.status_code == 200 and response.json()["expires_at"] is None
    with session_factory() as session:
        service = read_only_management_service(inventory_client.app, session)
        repo = PermissionGrantRepository(session)
        assert expire_due(session, service) == 0
        grant = repo.get(ids[0])
        assert grant.access_enabled and grant.scheduled_by == "manager"
        grant.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()
        assert grant.enabled and not grant.access_enabled
        assert [g.id for g in repo.list_for_role(grant.role_id)] == [ids[1]]
        assert expire_due(session, service) == 1
        session.commit()
        assert expire_due(session, service) == 0
        assert not grant.enabled and grant.disable_reason == "Temporary coverage"
        job, = JobRepository(session).list()
        assert job.payload["operation"] == "expire"
        actions = JobActionRepository(session).list_for_job(job.id)
        assert len(actions) == 2 and all(not a.approved for a in actions)
        assert all(a.action["parameters"]["permissions"] == "r-x" for a in actions)
        event, = [e for e in AuditEventRepository(session).list() if e.action == "grant_expired"]
        assert event.metadata_json["scheduled_by"] == "manager"


def confirmed_grant_request(
    client: TestClient, method: str, url: str, *, json: dict[str, object], headers: dict[str, str],
) -> httpx.Response:
    base = "/".join(url.split("/")[:3])
    operation = {"PATCH": "update", "DELETE": "delete"}.get(method, url.split("/")[-1])
    payload = {"operation": operation, "permission": json.get("permission")}
    review = request(client, "POST", base + "/preview", headers=headers, json=payload)
    token = review.json().get("preview_token", "0" * 64)
    return request(client, method, url, json={**json, "preview_token": token}, headers=headers)


def test_grant_preview_tracks_alternate_roles_and_rejects_stale_confirmation(
    inventory_client: TestClient, session_factory: sessionmaker[Session],
) -> None:
    with session_factory() as session:
        folder = Folder(path="/sftp/customer-a/inbound", owner="alice", group="upload", mode=0o750)
        upload = Role(name="upload", linux_group="sftp_customer_a_upload")
        other = Role(name="other", linux_group="sftp_other")
        reader = Role(name="reader", linux_group="sftp_reader")
        grant = PermissionGrant(folder=folder, role=upload, permission="write")
        session.add_all([
            grant, PermissionGrant(folder=folder, role=other, permission="write"),
            PermissionGrant(folder=folder, role=reader, permission="read"),
            User(username="alice", roles=[upload]), User(username="bob", roles=[upload, reader]),
            User(username="carl", roles=[other, upload]), User(username="dana", roles=[upload], enabled=False),
        ])
        session.commit()
        path = f"/permission-grants/{grant.id}"
        role_id = upload.id
    rights = (permissions.GRANT_READ, permissions.GRANT_DISABLE, permissions.RECONCILE_PLAN_READ,
              permissions.JOB_CREATE, permissions.JOB_READ, permissions.EFFECTIVE_ACCESS_READ)
    headers = create_principal_with_admin_permissions(session_factory, username="manager", granted_permissions=rights)
    denied = create_principal_with_admin_permissions(
        session_factory, username="remote", granted_permissions=rights, scope="/sftp/other",
    )
    operation = {"operation": "disable"}
    assert request(inventory_client, "POST", path + "/preview", headers=denied, json=operation).status_code == 403
    assert request(inventory_client, "GET", path + "/enforcement", headers=denied).status_code == 403
    review = request(inventory_client, "POST", path + "/preview", headers=headers, json=operation).json()
    assert [m["impact"] for m in review["members"]] == ["lost", "downgraded", "retained", "inactive"]
    assert review["members"][1]["remaining_roles"] == ["reader"]
    assert [a["kind"] for a in review["actions"]] == ["remove_acl", "remove_default_acl"]
    assert request(inventory_client, "GET", path + "/enforcement", headers=headers).json()["status"] == "enforced"
    with patch.object(FakeInventoryExecutor, "run", return_value=CommandResult(("stat",), 1, "", "unavailable", False)):
        changed = request(inventory_client, "POST", path + "/disable", headers=headers,
                          json={"reason": "End contract", "preview_token": review["preview_token"]})
        assert changed.status_code == 409
    with session_factory() as session:
        assert not JobRepository(session).list()
        session.add(User(username="eve", roles=[session.get(Role, role_id)]))
        session.commit()
    body = {"reason": "End contract", "preview_token": review["preview_token"]}
    assert request(inventory_client, "POST", path + "/disable", headers=headers, json=body).status_code == 409
    assert request(inventory_client, "GET", path, headers=headers).json()["enabled"]
    assert request(inventory_client, "POST", path + "/disable", headers=headers, json={"reason": "x"}).status_code == 422
    job = confirmed_grant_request(
        inventory_client, "POST", path + "/disable", headers=headers, json={"reason": "End contract"},
    ).json()
    result = request(inventory_client, "GET", path + "/enforcement", headers=headers).json()
    assert result["job"]["id"] == job["id"] and result["status"] == "pending"
    assert len(result["actions"]) == 2 and len(result["outstanding"]) == 2


def test_grant_lifecycle_without_members(inventory_client: TestClient, session_factory: sessionmaker[Session]) -> None:
    with session_factory() as session:
        folder = Folder(path="/sftp/customer-a/inbound", owner="alice", group="upload", mode=0o750)
        role = Role(name="upload", linux_group="sftp_customer_a_upload")
        grant = PermissionGrant(folder=folder, role=role, permission="write")
        session.add(grant)
        session.commit()
        path = f"/permission-grants/{grant.id}"
        pair = f"/roles/{role.id}/folders/{folder.id}/reconcile"
    rights = (permissions.EFFECTIVE_ACCESS_READ, permissions.JOB_READ, permissions.GRANT_READ, permissions.GRANT_UPDATE, permissions.GRANT_DELETE, permissions.GRANT_DISABLE,
              permissions.GRANT_ENABLE, permissions.JOB_CREATE, permissions.RECONCILE_PLAN_READ)
    headers = create_principal_with_admin_permissions(session_factory, username="manager", granted_permissions=rights)
    denied = create_principal_with_admin_permissions(
        session_factory, username="elsewhere", granted_permissions=rights, scope="/sftp/customer-b",
    )
    reason = {"reason": "Contract ended"}
    for method, suffix in (("POST", "/disable"), ("POST", "/enable"), ("DELETE", ""), ("PATCH", "")):
        body = {**reason, "permission": "read"} if method == "PATCH" else reason
        assert request(inventory_client, method, path + suffix, json={**body, "preview_token": "0"*64}, headers=denied).status_code == 403
    assert confirmed_grant_request(inventory_client, "DELETE", path, json=reason, headers=headers).status_code == 409
    assert confirmed_grant_request(inventory_client, "POST", path + "/disable", json={"reason": " "}, headers=headers).status_code == 422
    update = confirmed_grant_request(inventory_client, "PATCH", path, json={**reason, "permission": "read"}, headers=headers)
    assert update.status_code == 200, update.text
    with session_factory() as session:
        actions = JobActionRepository(session).list_for_job(update.json()["id"])
        assert [a.action_kind for a in actions] == ["set_acl", "set_default_acl"]
    disabled = confirmed_grant_request(inventory_client, "POST", path + "/disable", json=reason, headers=headers).json()
    assert disabled["payload"]["effective_permission"] is None
    state = request(inventory_client, "GET", path, headers=headers).json()
    assert not state["enabled"] and state["disabled_by"] == "manager" and state["disabled_at"]
    assert state["disable_reason"] == reason["reason"]
    with session_factory() as session:
        actions = JobActionRepository(session).list_for_job(disabled["id"])
        assert [a.action_kind for a in actions] == ["remove_acl", "remove_default_acl"]
        assert all(a.approval_required and not a.approved for a in actions)
    enabled = confirmed_grant_request(inventory_client, "POST", path + "/enable", json=reason, headers=headers).json()
    assert enabled["payload"]["effective_permission"] == "read"
    assert confirmed_grant_request(inventory_client, "POST", path + "/disable", json=reason, headers=headers).status_code == 200
    assert confirmed_grant_request(inventory_client, "DELETE", path, json=reason, headers=headers).status_code == 409
    with patch.object(FakeInventoryExecutor, "run", return_value=CommandResult(("stat",), 1, "", "unavailable", False)):
        assert confirmed_grant_request(inventory_client, "DELETE", path, json=reason, headers=headers).status_code == 409
    original = FakeInventoryExecutor.run

    def reconciled(host: FakeInventoryExecutor, args: Sequence[str]) -> CommandResult:
        if args[0] == "getfacl":
            return CommandResult(tuple(args), 0, f"# file: {args[-1]}\nuser::rwx\ngroup::r-x\nother::---\n", "", False)
        return original(host, args)

    with patch.object(FakeInventoryExecutor, "run", reconciled):
        deletion = confirmed_grant_request(inventory_client, "DELETE", path, json=reason, headers=headers).json()
    assert request(inventory_client, "GET", path, headers=headers).status_code == 404
    assert request(inventory_client, "POST", pair, json=reason, headers=headers).status_code == 200
    with session_factory() as session:
        event, = [e for e in AuditEventRepository(session).list() if e.action == "grant_delete"]
        assert event.actor == "manager" and event.metadata_json["job_id"] == deletion["id"]
        assert event.metadata_json["reason"] == reason["reason"]


def test_grant_fallback_and_worker_correlation(
    inventory_client: TestClient, session_factory: sessionmaker[Session],
) -> None:
    with session_factory() as session:
        folder = Folder(path="/sftp/customer-a/inbound", owner="alice", group="upload", mode=0o750)
        role = Role(name="upload", linux_group="sftp_customer_a_upload")
        read = PermissionGrant(folder=folder, role=role, permission="read")
        write = PermissionGrant(folder=folder, role=role, permission="write")
        session.add_all((read, write))
        session.commit()
        path = f"/permission-grants/{write.id}"
        pair = f"/roles/{role.id}/folders/{folder.id}/reconcile"
    rights = (permissions.EFFECTIVE_ACCESS_READ, permissions.JOB_READ, permissions.GRANT_READ, permissions.GRANT_UPDATE, permissions.GRANT_DISABLE,
              permissions.JOB_CREATE, permissions.RECONCILE_PLAN_READ)
    headers = create_principal_with_admin_permissions(session_factory, username="manager", granted_permissions=rights)
    reason = {"reason": "Reduce access"}
    duplicate = confirmed_grant_request(inventory_client, "PATCH", path, json={**reason, "permission": "read"}, headers=headers)
    assert duplicate.status_code == 409
    unchanged = request(inventory_client, "POST", pair, json=reason, headers=headers).json()
    assert unchanged["status"] == "succeeded" and unchanged["result"]["already_matches"]
    job = confirmed_grant_request(inventory_client, "POST", path + "/disable", json=reason, headers=headers).json()
    assert job["payload"]["effective_permission"] == "read"
    with session_factory() as session:
        worker = WorkerApplyService(session, executor=RetirementExecutor(), managed_roots=("/sftp",), real_execution_enabled=True)
        actions = worker.actions.list_for_job(job["id"])
        assert [a.action["parameters"]["permissions"] for a in actions] == ["r-x", "r-x"]
        for index, action in enumerate(actions):
            worker.apply.approve_persistent_action(action, repository=worker.actions, approved_by="reviewer")
            with patch("sftp_access_manager.core.apply.ensure_group_acl"), patch(
                "sftp_access_manager.core.apply.ensure_group_default_acl"
            ):
                assert worker.apply_job_action(action.id).applied_count == 1
            assert JobRepository(session).get(job["id"]).status == ("pending" if not index else "succeeded")
            # This fake still reports the old ACL after the worker claims success.
            status = request(inventory_client, "GET", path + "/enforcement", headers=headers).json()
            assert status["status"] == ("partial" if not index else "drift")
        assert any(e.action == "grant_reconciliation" and e.target_id == job["id"] and e.result == "succeeded"
                   for e in AuditEventRepository(session).list())


def test_grant_disable_with_failed_inventory(inventory_client: TestClient, session_factory: sessionmaker[Session]) -> None:
    with session_factory() as session:
        folder = Folder(path="/sftp/customer-a/inbound", owner="alice", group="upload", mode=0o750)
        role = Role(name="upload", linux_group="sftp_customer_a_upload")
        grant = PermissionGrant(folder=folder, role=role, permission="write")
        session.add(grant)
        session.commit()
        path = f"/permission-grants/{grant.id}"
    rights = (permissions.EFFECTIVE_ACCESS_READ, permissions.JOB_READ, permissions.GRANT_READ, permissions.GRANT_DISABLE, permissions.JOB_CREATE, permissions.RECONCILE_PLAN_READ)
    headers = create_principal_with_admin_permissions(session_factory, username="manager", granted_permissions=rights)
    with patch.object(FakeInventoryExecutor, "run", return_value=CommandResult(("stat",), 1, "", "unavailable", False)):
        job = confirmed_grant_request(inventory_client, "POST", path + "/disable", json={"reason": "Contract ended"}, headers=headers).json()
        assert request(inventory_client, "GET", path + "/enforcement", headers=headers).json()["status"] == "unverified"
    assert job["status"] == "failed"
    assert request(inventory_client, "GET", path + "/enforcement", headers=headers).json()["status"] == "failed"
    pair = f"/roles/{job['payload']['role_id']}/folders/{job['payload']['folder_id']}/reconcile"
    retry = request(inventory_client, "POST", pair, json={"reason": "Inventory restored"}, headers=headers).json()
    assert retry["status"] == "pending"
    assert request(inventory_client, "GET", path + "/enforcement", headers=headers).json()["job"]["id"] == retry["id"]
    assert not request(inventory_client, "GET", path, headers=headers).json()["enabled"]
    with session_factory() as session:
        assert not JobActionRepository(session).list_for_job(job["id"])


def test_edit_profile_and_reassign_root(client: TestClient, session_factory: sessionmaker[Session]) -> None:
    with session_factory() as session:
        first = Folder(path="/sftp/customer-a", owner="alice", group="upload", mode=0o750)
        second = Folder(path="/sftp/customer-b", owner="bob", group="upload", mode=0o750)
        user = User(username="alice", sftp_root_folder=first)
        session.add_all((user, second))
        session.commit()
        path = f"/users/{user.id}"
        destination = second.id
    rights = (permissions.USER_UPDATE, permissions.USER_CHANGE_ROOT, permissions.PRINCIPAL_READ, permissions.FOLDER_READ)
    headers = create_principal_with_admin_permissions(
        session_factory, username="editor", scope="/sftp", granted_permissions=rights)
    limited = create_principal_with_admin_permissions(
        session_factory, username="local", scope="/sftp/customer-a", granted_permissions=rights)
    profile = {"owner": "Operations", "contact_email": "ops@example.org", "description": "Reports"}
    edited = request(client, "PATCH", path, headers=limited, json=profile)
    assert edited.status_code == 200, edited.text
    assert edited.json()["sftp_root_path"] == "/sftp/customer-a"
    assert all(edited.json()[k] == v for k, v in profile.items())
    for invalid in ({"username": "bob"}, {"enabled": False}, {"contact_email": "invalid"}, {}):
        assert request(client, "PATCH", path, headers=headers, json=invalid).status_code == 422
    change = {"sftp_root_folder_id": destination}
    assert request(client, "PATCH", path, headers=limited, json=change).status_code == 403
    assert request(client, "PATCH", path, headers=limited, json={"sftp_root_folder_id": None}).status_code == 403
    moved = request(client, "PATCH", path, headers=headers, json=change)
    assert moved.json()["sftp_root_path"] == "/sftp/customer-b"
    assert moved.json()["owner"] == "Operations"
    cleared = request(client, "PATCH", path, headers=headers, json={"sftp_root_folder_id": None, "owner": None})
    assert cleared.json()["owner"] is None and cleared.json()["sftp_root_path"] is None
    with session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Folder)) == 2


def test_reversible_lifecycle(inventory_client: TestClient, session_factory: sessionmaker[Session]) -> None:
    with session_factory() as session:
        user = User(username="alice", roles=[Role(name="upload", linux_group="upload")])
        session.add(user)
        session.commit()
        path = f"/users/{user.id}"
    headers = create_principal_with_admin_permissions(
        session_factory, username="operator", scope="/sftp", granted_permissions=(
            permissions.PRINCIPAL_READ, permissions.USER_DISABLE, permissions.USER_DELETE,
            permissions.USER_SUSPEND, permissions.USER_ENABLE, permissions.USER_CANCEL,
            permissions.USER_EXPIRY, permissions.JOB_CREATE, permissions.JOB_APPROVE, permissions.JOB_REAPPROVE, permissions.INVENTORY_READ,
        ))
    host = RetirementExecutor()
    policy = ExecutionPolicy(mode=ExecutionPolicyMode.RESTRICTED_CAPABILITIES, allowed_capabilities=frozenset({
        ExecutionCapability.USER_DISABLE, ExecutionCapability.USER_ENABLE, ExecutionCapability.USER_SUSPEND,
        ExecutionCapability.USER_EXPIRY, ExecutionCapability.USER_DELETE,
    }))

    def submit(stage: str, **fields: object) -> httpx.Response:
        return request(inventory_client, "POST", path + "/" + stage, headers=headers,
                       json={"confirm_username": "alice", "reason": "Account review", **fields})

    def approved(stage: str, **fields: object) -> tuple[str, str]:
        result = submit(stage, **fields)
        assert result.status_code == 202, result.text
        job_id = result.json()["id"]
        with session_factory() as session:
            action, = JobActionRepository(session).list_for_job(job_id)
            action_id = action.id
        response = request(inventory_client, "POST", f"/jobs/{job_id}/actions/{action_id}/approve",
                           headers=headers, json={"reason": "Reviewed"})
        assert response.status_code == 200, response.text
        return job_id, action_id

    def execute(stage: str, **fields: object) -> dict[str, object]:
        _, action_id = approved(stage, **fields)
        with session_factory() as session:
            worker = WorkerApplyService(session, executor=host, managed_roots=("/sftp",),
                                        real_execution_enabled=True, execution_policy=policy)
            result = worker.apply_job_action(action_id)
            assert result.applied_count == 1, result
        return request(inventory_client, "GET", path, headers=headers).json()

    queued, old_id = approved("disable")
    assert submit("suspend").status_code == 409
    assert submit("cancel", job_id="incorrect").status_code == 409
    assert submit("cancel", job_id=queued).status_code == 200
    assert request(inventory_client, "POST", f"/jobs/{queued}/actions/{old_id}/reapprove",
                   headers=headers, json={"reason": "Repeat"}).status_code == 409
    with session_factory() as session:
        worker = WorkerApplyService(session, executor=host, managed_roots=("/sftp",),
                                    real_execution_enabled=True, execution_policy=policy)
        assert worker.apply_job_action(old_id).skipped_count == 1
        assert JobActionRepository(session).get(old_id).apply_status == "cancelled"
    assert not host.commands
    assert submit("expiry", expires_on="2000-01-01").status_code == 422
    assert execute("expiry", expires_on="2099-01-02")["expires_on"] == "2099-01-02"
    suspended = execute("suspend")
    assert suspended["suspended"] and not suspended["enabled"] and host.expired
    assert submit("delete").status_code == 409
    assert execute("enable")["enabled"] and not host.expired
    assert host.expiry_text == "Jan 02, 2099"
    assert execute("expiry", expires_on=None)["expires_on"] is None
    assert execute("disable")["can_delete"]
    deletion, _ = approved("delete")
    cancelled = submit("cancel", job_id=deletion)
    assert cancelled.status_code == 200 and cancelled.json()["disable_applied"]
    assert execute("enable")["enabled"]
    assert execute("disable")["can_delete"]
    with session_factory() as session:
        assert session.scalar(select(User)).roles[0].name == "upload"


def test_two_stage_retirement(inventory_client: TestClient, session_factory: sessionmaker[Session]) -> None:
    with session_factory() as session:
        user = User(username="alice")
        user.roles.append(Role(name="upload", linux_group="sftp_upload"))
        user.inbound_authorized_keys.append(InboundAuthorizedKey(public_key=PUBLIC_KEY, fingerprint="SHA256:client"))
        user.service_account_identity_keys.append(ServiceAccountIdentityKey(
            public_key=SECOND_PUBLIC_KEY, fingerprint="SHA256:service", private_key_reference="vault/key"))
        session.add(user)
        session.commit()
        user_id = user.id
        job = JobRepository(session).create(kind="reconcile", dry_run=True)
        service = ApplyService(executor=object(), managed_roots=("/sftp",))
        repo = JobActionRepository(session)
        stale, = service.create_persistent_actions(
            job_id=job.id, repository=repo,
            plan=ActionPlan(actions=(PlannedAction(
                kind=ActionKind.CREATE_USER, description="Earlier provisioning",
                parameters={"username": "alice", "resource_scope": "/sftp"},
            ),), dry_run=True),
        )
        service.approve_persistent_action(stale, repository=repo, approved_by="operator")
        session.commit()
        stale_id = stale.id
    path = f"/users/{user_id}"
    headers = create_principal_with_admin_permissions(
        session_factory, username="operator", scope="/sftp",
        granted_permissions=(permissions.USER_DISABLE, permissions.USER_DELETE, permissions.PRINCIPAL_READ,
                             permissions.PRINCIPAL_CREATE, permissions.JOB_CREATE, permissions.JOB_APPROVE, permissions.JOB_REAPPROVE,
                             permissions.INVENTORY_READ),
    )
    body = {"confirm_username": "alice", "reason": "Offboarding ticket 42"}
    limited = create_principal_with_admin_permission(session_factory, username="viewer", scope="/sftp")
    assert request(inventory_client, "POST", path + "/disable", json=body, headers=limited).status_code == 403
    assert request(inventory_client, "POST", path + "/disable", json={**body, "confirm_username": "bob"},
                   headers=headers).status_code == 409
    host = RetirementExecutor()
    policy = ExecutionPolicy(mode=ExecutionPolicyMode.RESTRICTED_CAPABILITIES,
                             allowed_capabilities=frozenset({ExecutionCapability.USER_CREATE,
                                                            ExecutionCapability.USER_DISABLE,
                                                            ExecutionCapability.USER_DELETE}))

    def submit(stage: str) -> httpx.Response:
        return request(inventory_client, "POST", path + "/" + stage, json=body, headers=headers)

    def queue_and_approve(stage: str) -> str:
        response = submit(stage)
        assert response.status_code == 202, response.text
        assert submit(stage).status_code == 409
        job_id = response.json()["id"]
        with session_factory() as session:
            action, = JobActionRepository(session).list_for_job(job_id)
            assert action.action["destructive"] is True
            assert action.approval_required and not action.approved
            action_id = action.id
        approved = request(inventory_client, "POST", f"/jobs/{job_id}/actions/{action_id}/approve",
                           headers=headers, json={"reason": "Reviewed identity"})
        assert approved.status_code == 200, approved.text
        return action_id

    def apply(action_id: str, *, retry: bool = False) -> str:
        with session_factory() as session:
            worker = WorkerApplyService(session, executor=host, managed_roots=("/sftp",),
                                        real_execution_enabled=True, execution_policy=policy)
            result = worker.apply_job_action(action_id, retry_failed=retry)
            return result.per_action_results[0].status

    assert submit("delete").status_code == 409
    disable = queue_and_approve("disable")
    assert submit("delete").status_code == 409
    assert not host.commands
    assert apply(disable) == "applied"
    with session_factory() as session:
        job_id = JobActionRepository(session).get(disable).job_id
    assert request(inventory_client, "POST", f"/jobs/{job_id}/actions/{disable}/reapprove",
                   headers=headers, json={"reason": "Repeat"}).status_code == 409
    assert host.expired and not host.deleted
    detail = request(inventory_client, "GET", path, headers=headers).json()
    assert detail["disable_applied"] and not detail["enabled"] and detail["can_delete"]
    deletion = queue_and_approve("delete")
    host.uid = 2002
    assert apply(deletion) == "failed"
    host.uid = 1001
    host.expired = False
    assert apply(deletion, retry=True) == "failed"
    assert not host.deleted
    host.expired = True
    assert apply(deletion, retry=True) == "applied"
    assert host.deleted
    before = host.commands.copy()
    assert apply(stale_id) == "refused"
    assert host.commands == before
    assert request(inventory_client, "GET", path, headers=headers).status_code == 404
    assert request(inventory_client, "POST", "/users", headers=headers, json={"username": "alice"}).status_code == 409
    with session_factory() as session:
        assert session.scalar(select(func.count()).select_from(user_roles)) == 0
        assert session.scalar(select(Role)).name == "upload"
        assert session.scalar(select(InboundAuthorizedKey)) is None
        assert session.scalar(select(ServiceAccountIdentityKey)) is None
        assert JobActionRepository(session).get(deletion).apply_status == "applied"
        assert AuditEventRepository(session).list()


def test_disabled_flag_alone_never_allows_removal(
    inventory_client: TestClient, session_factory: sessionmaker[Session],
) -> None:
    with session_factory() as session:
        alice = User(username="alice", enabled=False)
        session.add(alice)
        session.commit()
        user_id = alice.id
    headers = create_principal_with_admin_permissions(
        session_factory, username="admin", scope="/sftp",
        granted_permissions=(permissions.USER_DELETE, permissions.JOB_CREATE, permissions.INVENTORY_READ),
    )
    response = request(inventory_client, "POST", f"/users/{user_id}/delete", headers=headers,
                       json={"confirm_username": "alice", "reason": "Offboarding"})
    assert response.status_code == 409
    with session_factory() as session:
        assert session.scalar(select(JobAction)) is None


class FakeInventoryExecutor:
    """Fake inventory command executor for API tests."""

    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        if command[:2] == ("stat", "-c") and command[2].startswith("%f:"):
            return CommandResult(command, 0, "41ed:0:0:1:2:timestamp", "", False)
        if command[:2] == ("getfacl", "--numeric"):
            return CommandResult(command, 0, "user::rwx\ngroup::r-x\nother::r-x", "", False)
        outputs = {
            ("getent", "initgroups", "alice"): "alice 1001 2000",
            ("getent", "passwd"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/sftp/alice:/sbin/nologin\n",
            ("getent", "group"): "sftp:x:2000:alice\n",
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/customer-a/inbound"): (
                "/sftp/customer-a/inbound\tdirectory\troot\tsftp\t770\t4096\n"
            ),
            ("getfacl", "--absolute-names", "/sftp/customer-a/inbound"): (
                "# file: /sftp/customer-a/inbound\n"
                "user::rwx\n"
                "group:sftp_customer_a_upload:rwx\n"
                "default:group:sftp_customer_a_upload:rwx\n"
                "mask::rwx\n"
                "other::---\n"
            ),
            ("sestatus",): "SELinux status: enabled\nCurrent mode: enforcing\nLoaded policy name: targeted\n",
            ("ls", "-Zd", "/sftp/customer-a/inbound"): (
                "system_u:object_r:ssh_home_t:s0 /sftp/customer-a/inbound\n"
            ),
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice/.ssh/authorized_keys"): (
                "/sftp/alice/.ssh/authorized_keys\tregular file\talice\talice\t600\t128\n"
            ),
            ("cat", "/sftp/alice/.ssh/authorized_keys"): (
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEapikeymaterial1234567890 Alice laptop\n"
            ),
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice"): (
                "/sftp/alice\tdirectory\talice\tsftp_users\t750\t4096\n"
            ),
            ("getfacl", "--absolute-names", "/sftp/alice"): (
                "# file: /sftp/alice\n"
                "user::rwx\n"
                "group:sftp_users:r-x\n"
                "default:group:sftp_users:r-x\n"
                "mask::r-x\n"
                "other::---\n"
            ),
        }
        return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)


class DriftApiFakeInventoryExecutor:
    """Fake inventory executor returning drifted actual state."""

    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        outputs = {
            ("getent", "passwd"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group"): "sftp_customer_a_upload:x:2000:\n",
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/customer-a/inbound"): (
                "/sftp/customer-a/inbound\tdirectory\talice\tsftp_customer_a_upload\t770\t4096\n"
            ),
            ("getfacl", "--absolute-names", "/sftp/customer-a/inbound"): (
                "# file: /sftp/customer-a/inbound\n"
                "user::rwx\n"
                "group::rwx\n"
                "mask::rwx\n"
                "other::---\n"
            ),
            ("sestatus",): "SELinux status: enabled\nCurrent mode: enforcing\nLoaded policy name: targeted\n",
            ("ls", "-Zd", "/sftp/customer-a/inbound"): (
                "system_u:object_r:wrong_t:s0 /sftp/customer-a/inbound\n"
            ),
        }
        return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)


class ReconcileApiFakeInventoryExecutor:
    """Fake inventory executor returning one destructive reconciliation finding."""

    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        outputs = {
            ("getent", "passwd"): (
                "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n"
                "bob:x:1002:1002:Bob:/home/bob:/sbin/nologin\n"
            ),
            ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/sftp/alice:/sbin/nologin\n",
            ("getent", "group"): "sftp_customer_a_upload:x:2000:alice,bob\n",
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/customer-a/inbound"): (
                "/sftp/customer-a/inbound\tdirectory\talice\tsftp_customer_a_upload\t770\t4096\n"
            ),
            ("getfacl", "--absolute-names", "/sftp/customer-a/inbound"): (
                "# file: /sftp/customer-a/inbound\n"
                "user::rwx\n"
                "group:sftp_customer_a_upload:rwx\n"
                "default:group:sftp_customer_a_upload:rwx\n"
                "mask::rwx\n"
                "other::---\n"
            ),
        }
        if command == ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice/.ssh/authorized_keys"):
            return CommandResult(args=command, returncode=1, stdout="", stderr="not found", dry_run=False)
        return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)


class WorkflowReconcileApiFakeInventoryExecutor:
    """Fake inventory executor returning a missing managed Linux user."""

    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        outputs = {
            ("getent", "passwd"): "root:x:0:0:root:/root:/bin/bash\n",
            ("getent", "group"): "root:x:0:\n",
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice"): (
                "/sftp/alice\tdirectory\talice\tsftp_users\t750\t4096\n"
            ),
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/bob"): (
                "/sftp/bob\tdirectory\tbob\tsftp_users\t750\t4096\n"
            ),
            ("getfacl", "--absolute-names", "/sftp/alice"): (
                "# file: /sftp/alice\n"
                "user::rwx\n"
                "group::r-x\n"
                "mask::r-x\n"
                "other::---\n"
            ),
            ("getfacl", "--absolute-names", "/sftp/bob"): (
                "# file: /sftp/bob\n"
                "user::rwx\n"
                "group::r-x\n"
                "mask::r-x\n"
                "other::---\n"
            ),
        }
        return CommandResult(args=command, returncode=0, stdout=outputs[command], stderr="", dry_run=False)


@pytest.fixture
def session_factory() -> Iterator[sessionmaker[Session]]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@pytest.fixture
def client(session_factory: sessionmaker[Session]) -> TestClient:
    return TestClient(create_app(session_factory=session_factory, managed_root="/sftp"))


@pytest.fixture
def inventory_client(session_factory: sessionmaker[Session]) -> TestClient:
    return TestClient(
        create_app(
            session_factory=session_factory,
            managed_root="/sftp",
            inventory_executor=FakeInventoryExecutor(),
        )
    )


@pytest.fixture
def drift_client(session_factory: sessionmaker[Session]) -> TestClient:
    return TestClient(
        create_app(
            expected_selinux_context="system_u:object_r:ssh_home_t:s0",
            session_factory=session_factory,
            managed_root="/sftp",
            inventory_executor=DriftApiFakeInventoryExecutor(),
        )
    )


@pytest.fixture
def reconcile_executor() -> ReconcileApiFakeInventoryExecutor:
    return ReconcileApiFakeInventoryExecutor()


@pytest.fixture
def reconcile_client(
    session_factory: sessionmaker[Session],
    reconcile_executor: ReconcileApiFakeInventoryExecutor,
) -> TestClient:
    return TestClient(
        create_app(
            session_factory=session_factory,
            managed_root="/sftp",
            inventory_executor=reconcile_executor,
        )
    )


@pytest.fixture
def workflow_reconcile_executor() -> WorkflowReconcileApiFakeInventoryExecutor:
    return WorkflowReconcileApiFakeInventoryExecutor()


@pytest.fixture
def workflow_reconcile_client(
    session_factory: sessionmaker[Session],
    workflow_reconcile_executor: WorkflowReconcileApiFakeInventoryExecutor,
) -> TestClient:
    return TestClient(
        create_app(
            session_factory=session_factory,
            managed_root="/sftp",
            inventory_executor=workflow_reconcile_executor,
        )
    )


def request(
    client: TestClient,
    method: str,
    url: str,
    *,
    json: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """Execute an ASGI request against the TestClient app without opening sockets."""

    async def send() -> httpx.Response:
        transport = httpx.ASGITransport(app=client.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as async_client:
            return await async_client.request(method, url, json=json, headers=headers)

    return asyncio.run(send())


def test_role_dependencies_and_disabled_role_guards(
    inventory_client: TestClient, session_factory: sessionmaker[Session],
) -> None:
    manager = create_principal_with_admin_permissions(
        session_factory, username="ops", scope="/sftp",
        granted_permissions=(permissions.ACCESS_ROLE_READ, permissions.ACCESS_ROLE_UPDATE,
                             permissions.ACCESS_ROLE_ASSIGN_MEMBER, permissions.GRANT_CREATE))
    reader = create_principal_with_admin_permissions(
        session_factory, username="reader", scope="/sftp", granted_permissions=(permissions.ACCESS_ROLE_READ,))
    with session_factory.begin() as db:
        role = Role(name="billing", linux_group="sftp_billing")
        disabled = Role(name="closed", linux_group="sftp_closed", enabled=False)
        user = User(username="bob", roles=[role])
        folder = Folder(path="/sftp/test", owner="root", group=role.linux_group, mode=0o750)
        db.add_all([disabled, user, PermissionGrant(folder=folder, role=role, permission="read", enabled=False)])
        db.flush()
        path = "/roles/" + role.id
    preview = request(inventory_client, "GET", path + "/preview", headers=manager).json()
    assert [preview[k] for k in ("members", "grants", "owned_folders")] == [1, 1, 1]
    body = {"decision": "disable", "reason": "close", "confirm_name": "billing",
            "preview_token": preview["preview_token"]}
    for headers, status in ((reader, 403), (manager, 409)):
        assert request(inventory_client, "POST", path + "/lifecycle", headers=headers, json=body).status_code == status
    assert request(inventory_client, "POST", f"/users/{user.id}/roles/{disabled.id}", headers=manager).status_code == 409
    assert request(inventory_client, "POST", "/permission-grants", headers=manager,
                   json={"role_id": disabled.id, "folder_id": folder.id, "permission": "read"}).status_code == 409


def test_empty_role_lifecycle(inventory_client: TestClient, session_factory: sessionmaker[Session]) -> None:
    admin = create_principal_with_admin_permissions(
        session_factory, username="manager", scope="/sftp",
        granted_permissions=(permissions.ACCESS_ROLE_CREATE, permissions.ACCESS_ROLE_READ,
                             permissions.ACCESS_ROLE_UPDATE, permissions.JOB_CREATE, permissions.INVENTORY_READ))
    client = inventory_client
    data = {"name": "archive", "linux_group": "sftp_archive"}
    created = request(client, "POST", "/roles", headers=admin, json=data)
    assert created.status_code == 201, created.text
    path = "/roles/" + created.json()["id"]

    def confirmation() -> dict[str, object]:
        result = request(client, "GET", path + "/preview", headers=admin)
        assert result.status_code == 200, result.text
        return {"confirm_name": "archive", "reason": "end of contract", "preview_token": result.json()["preview_token"]}

    old = confirmation()
    assert request(client, "POST", path + "/delete", headers=admin, json=old).status_code == 409
    updated = request(client, "PATCH", path, headers=admin, json={"description": "Closed", "reason": "update"})
    assert updated.json()["description"] == "Closed"
    assert request(client, "POST", path + "/lifecycle", headers=admin,
                   json={**old, "decision": "disable"}).status_code == 409
    for decision in ("disable", "restore", "disable"):
        changed = request(client, "POST", path + "/lifecycle", headers=admin,
                          json={**confirmation(), "decision": decision})
        assert changed.status_code == 200, changed.text
        assert changed.json()["enabled"] == (decision == "restore")
    confirmed = confirmation()
    response = request(client, "POST", path + "/delete", headers=admin, json=confirmed)
    assert response.status_code == 202, response.text
    assert response.json()["payload"]["managed_root"] == "/sftp"
    assert request(client, "POST", path + "/delete", headers=admin, json=confirmed).status_code == 409
    assert request(client, "GET", path, headers=admin).json()["delete_job_id"] == response.json()["id"]


def test_health_check(client: TestClient) -> None:
    response = request(client, "GET", "/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_create_user_accepts_valid_managed_sftp_root_folder(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    desired_state_headers = create_desired_state_admin_headers(session_factory, username="root-folder-admin")
    folder = request(
        client,
        "POST",
        "/folders",
        json={"path": "/sftp/alice", "owner": "alice", "group": "sftp_users", "mode": 0o750},
        headers=desired_state_headers,
    ).json()
    access_state_headers = create_access_state_admin_headers(session_factory, username="root-user-admin")

    response = request(
        client,
        "POST",
        "/users",
        json={"username": "alice", "sftp_root_folder_id": folder["id"]},
        headers=access_state_headers,
    )

    assert response.status_code == 201
    assert response.json()["sftp_root_folder_id"] == folder["id"]
    assert response.json()["sftp_root_path"] == "/sftp/alice"


def test_create_user_rejects_sftp_root_folder_outside_managed_root(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory() as session:
        folder = Folder(path="/outside/alice", owner="alice", group="sftp_users", mode=0o750)
        session.add(folder)
        session.commit()
        folder_id = folder.id

    response = request(
        client,
        "POST",
        "/users",
        json={"username": "alice", "sftp_root_folder_id": folder_id},
        headers=create_access_state_admin_headers(session_factory, username="unsafe-root-user-admin"),
    )

    assert response.status_code == 422


def test_management_api_dry_run_policy_job_milestone(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username="access-state-admin",
    )
    user_response = request(client, "POST", "/users", json={"username": "alice"}, headers=access_state_headers)
    assert user_response.status_code == 201
    user = user_response.json()

    role_response = request(
        client,
        "POST",
        "/roles",
        json={"name": "customer_a_upload", "linux_group": "sftp_customer_a_upload"},
        headers=access_state_headers,
    )
    assert role_response.status_code == 201
    role = role_response.json()

    assign_response = request(client, "POST", f"/users/{user['id']}/roles/{role['id']}", headers=access_state_headers)
    assert assign_response.status_code == 200

    desired_state_headers = create_desired_state_admin_headers(
        session_factory,
        username="desired-state-admin",
    )
    folder_response = request(
        client,
        "POST",
        "/folders",
        json={
            "path": "/sftp/customer-a/inbound",
            "owner": "alice",
            "group": "sftp_customer_a_upload",
            "mode": 0o770,
        },
        headers=desired_state_headers,
    )
    assert folder_response.status_code == 201
    folder = folder_response.json()

    grant_response = request(
        client,
        "POST",
        "/permission-grants",
        json={
            "role_id": role["id"],
            "folder_id": folder["id"],
            "permission": "write",
        },
        headers=desired_state_headers,
    )
    assert grant_response.status_code == 201
    grant = grant_response.json()
    assert request(client, "GET", "/permission-grants", headers=desired_state_headers).json() == [grant]

    job_headers = create_principal_with_admin_permissions(
        session_factory,
        username="admin",
        granted_permissions=(permissions.JOB_CREATE, permissions.RECONCILE_PLAN_READ),
        scope="/sftp",
    )
    job_response = request(
        client,
        "POST",
        "/jobs/preview-apply",
        json={"actor": "spoofed-admin", "managed_root": "/sftp"},
        headers=job_headers,
    )
    assert job_response.status_code == 201
    job = job_response.json()

    assert user["username"] == "alice"
    assert role["name"] == "customer_a_upload"
    assert folder["path"] == "/sftp/customer-a/inbound"
    assert grant["permission"] == "write"
    assert job["kind"] == "preview_apply_policy"
    assert job["status"] == "succeeded"
    assert job["dry_run"] is True
    assert job["logs"] == [
        "DRY RUN: groupadd sftp_customer_a_upload",
        "DRY RUN: useradd alice",
        "DRY RUN: usermod -aG sftp_customer_a_upload alice",
        "DRY RUN: mkdir -p /sftp/customer-a/inbound",
        "DRY RUN: setfacl -m g:sftp_customer_a_upload:rwx /sftp/customer-a/inbound",
    ]
    assert [action["kind"] for action in job["result"]["actions"]] == [
        "create_group",
        "create_user",
        "add_user_to_group",
        "ensure_directory",
        "set_acl",
    ]

    get_job_headers = create_principal_with_admin_permission(session_factory, scope="/sftp")
    get_job_response = request(client, "GET", f"/jobs/{job['id']}", headers=get_job_headers)
    assert get_job_response.status_code == 200
    assert get_job_response.json()["status"] == "succeeded"

    audit_response = request(
        client,
        "GET",
        "/audit-events",
        headers=create_principal_with_admin_permission(
            session_factory,
            username="auditor",
            permission=permissions.AUDIT_READ,
            scope="/sftp",
        ),
    )
    assert audit_response.status_code == 200
    audit_events = audit_response.json()
    assert [event["action"] for event in audit_events] == [
        "job_created",
        "job_started",
        "policy_plan_generated",
        "job_succeeded",
    ]
    assert audit_events[0]["actor"] == "admin"


def create_persisted_job_action(session_factory: sessionmaker[Session]) -> tuple[str, str]:
    """Create one persisted job action for API approval/status tests."""
    with session_factory() as session:
        job = JobRepository(session).create(kind="manual_review", dry_run=False)
        action = PlannedAction(
            kind=ActionKind.SET_ACL,
            description="Set ACL group:sftp_customer_a_upload:rwx on /sftp/customer-a/inbound",
            parameters={
                "path": "/sftp/customer-a/inbound",
                "target_type": "group",
                "target": "sftp_customer_a_upload",
                "permissions": "rwx",
            },
        )
        (job_action,) = ApplyService(
            executor=object(),
            managed_roots=("/sftp", "/sftp/customer-a"),
            real_execution_enabled=False,
        ).create_persistent_actions(
            job_id=job.id,
            plan=ActionPlan(actions=(action,), dry_run=True),
            repository=JobActionRepository(session),
        )
        session.commit()
        return job.id, job_action.id


def create_workflow_reconcile_user(session_factory: sessionmaker[Session]) -> str:
    """Create one managed user with a linked SFTP root for workflow tests."""
    with session_factory() as session:
        folder = Folder(path="/sftp/alice", owner="alice", group="sftp_users", mode=0o750)
        user = User(username="alice", sftp_root_folder=folder)
        session.add_all((folder, user))
        session.commit()
        return user.id


def create_bulk_workflow_reconcile_users(session_factory: sessionmaker[Session]) -> tuple[str, str]:
    """Create two managed users with linked SFTP roots for bulk workflow tests."""
    with session_factory() as session:
        alice_root = Folder(path="/sftp/alice", owner="alice", group="sftp_users", mode=0o750)
        bob_root = Folder(path="/sftp/bob", owner="bob", group="sftp_users", mode=0o750)
        alice = User(username="alice", sftp_root_folder=alice_root)
        bob = User(username="bob", sftp_root_folder=bob_root)
        session.add_all((alice_root, bob_root, alice, bob))
        session.commit()
        return alice.id, bob.id


def create_principal_with_admin_permission(
    session_factory: sessionmaker[Session],
    *,
    username: str = "operator",
    permission: str = permissions.JOB_READ,
    scope: str = "/sftp/customer-a",
    principal_type: str = "administrative_user",
    is_active: bool = True,
    role_active: bool = True,
    revoke_assignment: bool = False,
) -> dict[str, str]:
    """Create one principal with one administrative RBAC assignment."""
    return create_principal_with_admin_permissions(
        session_factory,
        username=username,
        granted_permissions=(permission,),
        scope=scope,
        principal_type=principal_type,
        is_active=is_active,
        role_active=role_active,
        revoke_assignment=revoke_assignment,
    )


def create_principal_with_admin_permissions(
    session_factory: sessionmaker[Session],
    *,
    username: str,
    granted_permissions: tuple[str, ...],
    scope: str = "/sftp/customer-a",
    principal_type: str = "administrative_user",
    is_active: bool = True,
    role_active: bool = True,
    revoke_assignment: bool = False,
) -> dict[str, str]:
    """Create one principal with one scoped administrative role."""
    with session_factory() as session:
        principal = PrincipalRepository(session).create(
            principal_type=principal_type,
            username=username,
            is_active=is_active,
        )
        role = AdministrativeRoleRepository(session).create(
            name=f"{username}_role",
            is_active=role_active,
        )
        permission_rows = AdministrativePermissionRepository(session)
        for permission in granted_permissions:
            permission_row = permission_rows.get_by_name(permission) or permission_rows.create(name=permission)
            AdministrativeRoleRepository(session).attach_permission(role, permission_row)
        scopes = AdministrativeScopeRepository(session)
        scope_row = scopes.get_by_value(scope_value=scope) or scopes.create(scope_value=scope)
        assignment = AdministrativeRoleAssignmentRepository(session).create(
            principal=principal,
            role=role,
            scope=scope_row,
        )
        if revoke_assignment:
            AdministrativeRoleAssignmentRepository(session).revoke(assignment)
        session.commit()
        return {DEVELOPMENT_PRINCIPAL_HEADER: username}


def workflow_reconcile_denial_headers(
    session_factory: sessionmaker[Session],
    *,
    denial_case: str,
) -> dict[str, str]:
    """Return headers for one denied workflow reconcile-job case."""
    required_permissions = {
        permissions.PRINCIPAL_READ,
        permissions.RECONCILE_PLAN_READ,
        permissions.JOB_CREATE,
    }
    if denial_case == "end_user":
        username = "end-user-workflow-reconcile"
        with session_factory() as session:
            PrincipalRepository(session).create(principal_type="end_user", username=username)
            session.commit()
        return {DEVELOPMENT_PRINCIPAL_HEADER: username}
    missing_permission = {
        "missing_principal_read": permissions.PRINCIPAL_READ,
        "missing_reconcile_plan_read": permissions.RECONCILE_PLAN_READ,
        "missing_job_create": permissions.JOB_CREATE,
    }.get(denial_case)
    granted_permissions = tuple(sorted(required_permissions - {missing_permission}))
    return create_principal_with_admin_permissions(
        session_factory,
        username=f"{denial_case}-workflow-reconcile",
        granted_permissions=granted_permissions,
        scope="/sftp",
        is_active=denial_case != "inactive_principal",
        revoke_assignment=denial_case == "revoked_assignment",
    )


def create_desired_state_admin_headers(
    session_factory: sessionmaker[Session],
    *,
    username: str,
    scope: str = "/sftp",
) -> dict[str, str]:
    """Create one principal allowed to manage folder and grant desired state."""
    return create_principal_with_admin_permissions(
        session_factory,
        username=username,
        granted_permissions=(
            permissions.FOLDER_READ,
            permissions.FOLDER_CREATE,
            permissions.GRANT_READ,
            permissions.GRANT_CREATE,
        ),
        scope=scope,
    )


def create_access_state_admin_headers(
    session_factory: sessionmaker[Session],
    *,
    username: str,
    scope: str = "/sftp",
) -> dict[str, str]:
    """Create one principal allowed to manage users, access roles, and membership."""
    return create_principal_with_admin_permissions(
        session_factory,
        username=username,
        granted_permissions=(
            permissions.PRINCIPAL_READ,
            permissions.PRINCIPAL_CREATE,
            permissions.ACCESS_ROLE_READ,
            permissions.ACCESS_ROLE_CREATE,
            permissions.ACCESS_ROLE_ASSIGN_MEMBER,
        ),
        scope=scope,
    )


def create_key_metadata_admin_headers(
    session_factory: sessionmaker[Session],
    *,
    username: str,
    scope: str = "/sftp",
) -> dict[str, str]:
    """Create one principal allowed to manage inbound and service key metadata."""
    return create_principal_with_admin_permissions(
        session_factory,
        username=username,
        granted_permissions=(
            permissions.AUTHORIZED_KEY_READ,
            permissions.AUTHORIZED_KEY_CREATE,
            permissions.AUTHORIZED_KEY_UPDATE,
            permissions.SERVICE_IDENTITY_KEY_READ,
            permissions.SERVICE_IDENTITY_KEY_CREATE,
            permissions.SERVICE_IDENTITY_KEY_UPDATE,
        ),
        scope=scope,
    )


def operational_read_denial_headers(
    session_factory: sessionmaker[Session],
    *,
    denial_case: str,
    required_permission: str,
    requested_scope: str = "/sftp",
) -> dict[str, str] | None:
    """Return headers for one denied operational-read authorization case."""
    if denial_case == "missing_principal":
        return None
    if denial_case == "unknown_principal":
        return {DEVELOPMENT_PRINCIPAL_HEADER: f"unknown-{required_permission}"}
    if denial_case == "end_user":
        username = f"end-user-{required_permission}"
        with session_factory() as session:
            PrincipalRepository(session).create(principal_type="end_user", username=username)
            session.commit()
        return {DEVELOPMENT_PRINCIPAL_HEADER: username}

    permission = required_permission
    scope = requested_scope
    is_active = True
    role_active = True
    revoke_assignment = False
    if denial_case == "inactive_principal":
        is_active = False
    elif denial_case == "missing_permission":
        permission = permissions.JOB_READ
    elif denial_case == "scope_mismatch":
        scope = "/sftp/customer-b"
    elif denial_case == "revoked_assignment":
        revoke_assignment = True
    elif denial_case == "inactive_role":
        role_active = False
    return create_principal_with_admin_permission(
        session_factory,
        username=f"{denial_case}-{required_permission}",
        permission=permission,
        scope=scope,
        is_active=is_active,
        role_active=role_active,
        revoke_assignment=revoke_assignment,
    )


def test_job_action_api_lists_and_gets_persisted_actions(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(session_factory)

    list_response = request(client, "GET", f"/jobs/{job_id}/actions", headers=headers)
    detail_response = request(client, "GET", f"/jobs/{job_id}/actions/{action_id}", headers=headers)

    assert list_response.status_code == 200
    assert detail_response.status_code == 200
    actions = list_response.json()["actions"]
    assert len(actions) == 1
    assert actions[0]["id"] == action_id
    assert actions[0]["action_kind"] == "set_acl"
    assert actions[0]["canonical_action_kind"] == "set_acl"
    assert actions[0]["description"] == "Set ACL group:sftp_customer_a_upload:rwx on /sftp/customer-a/inbound"
    assert actions[0]["parameters"] == {
        "path": "/sftp/customer-a/inbound",
        "target_type": "group",
        "target": "sftp_customer_a_upload",
        "permissions": "rwx",
    }
    assert actions[0]["resource_type"] == "acl"
    assert actions[0]["resource_scope"] == "/sftp/customer-a/inbound"
    assert actions[0]["resource_id"] is None
    assert actions[0]["managed_root"] == "/sftp/customer-a"
    assert actions[0]["approved"] is False
    assert detail_response.json() == actions[0]


def create_scoped_job_actions(session_factory: sessionmaker[Session]) -> tuple[str, str, str]:
    """Create two persisted path-scoped job actions in different scopes."""
    with session_factory() as session:
        job = JobRepository(session).create(kind="manual_review", dry_run=False)
        actions = (
            PlannedAction(
                kind=ActionKind.SET_ACL,
                description="Set Customer A ACL",
                parameters={
                    "path": "/sftp/customer-a/inbound",
                    "target_type": "group",
                    "target": "sftp_customer_a_upload",
                    "permissions": "rwx",
                },
            ),
            PlannedAction(
                kind=ActionKind.SET_ACL,
                description="Set Customer B ACL",
                parameters={
                    "path": "/sftp/customer-b/inbound",
                    "target_type": "group",
                    "target": "sftp_customer_b_upload",
                    "permissions": "rwx",
                },
            ),
        )
        job_actions = ApplyService(
            executor=object(),
            managed_roots=("/sftp", "/sftp/customer-a", "/sftp/customer-b"),
            real_execution_enabled=False,
        ).create_persistent_actions(
            job_id=job.id,
            plan=ActionPlan(actions=actions, dry_run=True),
            repository=JobActionRepository(session),
        )
        session.commit()
        return job.id, job_actions[0].id, job_actions[1].id


def create_mixed_scoped_unscoped_job_actions(session_factory: sessionmaker[Session]) -> tuple[str, str, str]:
    """Create one path-scoped action and one intentionally unscoped non-path action."""
    with session_factory() as session:
        job = JobRepository(session).create(kind="manual_review", dry_run=False)
        actions = (
            PlannedAction(
                kind=ActionKind.SET_ACL,
                description="Set Customer A ACL",
                parameters={
                    "path": "/sftp/customer-a/inbound",
                    "target_type": "group",
                    "target": "sftp_customer_a_upload",
                    "permissions": "rwx",
                },
            ),
            PlannedAction(
                kind=ActionKind.CREATE_GROUP,
                description="Create access group",
                parameters={"group": "sftp_customer_a_upload"},
            ),
        )
        job_actions = ApplyService(
            executor=object(),
            managed_roots=("/sftp", "/sftp/customer-a"),
            real_execution_enabled=False,
        ).create_persistent_actions(
            job_id=job.id,
            plan=ActionPlan(actions=actions, dry_run=True),
            repository=JobActionRepository(session),
        )
        assert job_actions[0].resource_scope == "/sftp/customer-a/inbound"
        assert job_actions[1].resource_scope is None
        session.commit()
        return job.id, job_actions[0].id, job_actions[1].id


def test_job_action_list_filters_to_authorized_actions(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, customer_a_action_id, customer_b_action_id = create_scoped_job_actions(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/customer-a")

    response = request(client, "GET", f"/jobs/{job_id}/actions", headers=headers)

    assert response.status_code == 200
    action_ids = [action["id"] for action in response.json()["actions"]]
    assert action_ids == [customer_a_action_id]
    assert customer_b_action_id not in action_ids


def test_job_action_list_includes_unscoped_actions_from_authorized_scoped_job(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, scoped_action_id, unscoped_action_id = create_mixed_scoped_unscoped_job_actions(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/customer-a")

    response = request(client, "GET", f"/jobs/{job_id}/actions", headers=headers)

    assert response.status_code == 200
    assert [action["id"] for action in response.json()["actions"]] == [scoped_action_id, unscoped_action_id]


def test_job_action_read_allows_parent_scope_assignment(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/customer-a")

    response = request(client, "GET", f"/jobs/{job_id}/actions/{action_id}", headers=headers)

    assert response.status_code == 200
    assert response.json()["resource_scope"] == "/sftp/customer-a/inbound"


def test_job_action_read_denies_missing_job_read_permission(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        permission=permissions.AUDIT_READ,
        scope="/sftp/customer-a",
    )

    response = request(client, "GET", f"/jobs/{job_id}/actions/{action_id}", headers=headers)

    assert response.status_code == 403


def test_job_action_read_denies_scope_mismatch(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/customer-b")

    response = request(client, "GET", f"/jobs/{job_id}/actions/{action_id}", headers=headers)

    assert response.status_code == 403


def test_job_action_read_denies_end_user_principal(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    with session_factory() as session:
        PrincipalRepository(session).create(principal_type="end_user", username="sftp_vendor_1")
        session.commit()

    response = request(
        client,
        "GET",
        f"/jobs/{job_id}/actions/{action_id}",
        headers={DEVELOPMENT_PRINCIPAL_HEADER: "sftp_vendor_1"},
    )

    assert response.status_code == 403


def test_job_action_read_denies_revoked_assignment(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        scope="/sftp/customer-a",
        revoke_assignment=True,
    )

    response = request(client, "GET", f"/jobs/{job_id}/actions/{action_id}", headers=headers)

    assert response.status_code == 403


def test_job_action_read_denies_inactive_principal(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        scope="/sftp/customer-a",
        is_active=False,
    )

    response = request(client, "GET", f"/jobs/{job_id}/actions/{action_id}", headers=headers)

    assert response.status_code == 403


def test_job_action_read_does_not_change_action_state(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(session_factory)

    response = request(client, "GET", f"/jobs/{job_id}/actions/{action_id}", headers=headers)

    assert response.status_code == 200
    with session_factory() as session:
        action = JobActionRepository(session).get(action_id)
        assert action is not None
        assert action.approved is False
        assert action.apply_status == "pending"
        assert action.execution_attempts == 0


def test_create_app_openapi_includes_job_action_approval_status_routes(client: TestClient) -> None:
    paths = client.app.openapi()["paths"]

    assert "/jobs" in paths
    assert "/jobs/{job_id}/actions" in paths
    assert "/jobs/{job_id}/actions/{action_id}" in paths
    assert "/jobs/{job_id}/actions/{action_id}/approve" in paths
    assert "/jobs/{job_id}/actions/{action_id}/reapprove" in paths
    assert "/jobs/{job_id}/apply" not in paths
    assert "/actions/{action_id}/apply" not in paths
    assert "/apply" not in paths


def test_list_jobs_returns_authorized_jobs(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/customer-a")

    response = request(client, "GET", "/jobs", headers=headers)

    assert response.status_code == 200
    assert [job["id"] for job in response.json()] == [job_id]
    assert response.json()[0]["created_at"] is not None


def test_list_jobs_filters_unauthorized_jobs_without_leaking_ids(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/other")

    response = request(client, "GET", "/jobs", headers=headers)

    assert response.status_code == 200
    assert response.json() == []


def test_job_read_allows_authorized_principal(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/customer-a")

    response = request(client, "GET", f"/jobs/{job_id}", headers=headers)

    assert response.status_code == 200
    assert response.json()["id"] == job_id


def test_job_read_allows_unscoped_actions_from_authorized_scoped_job(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _scoped_action_id, _unscoped_action_id = create_mixed_scoped_unscoped_job_actions(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/customer-a")

    response = request(client, "GET", f"/jobs/{job_id}", headers=headers)

    assert response.status_code == 200
    assert response.json()["id"] == job_id


def test_job_read_allows_parent_scope_for_child_action_scope(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp")

    response = request(client, "GET", f"/jobs/{job_id}", headers=headers)

    assert response.status_code == 200


def test_job_read_allows_multi_action_job_when_all_scopes_authorized(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _customer_a_action_id, _customer_b_action_id = create_scoped_job_actions(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp")

    response = request(client, "GET", f"/jobs/{job_id}", headers=headers)

    assert response.status_code == 200
    assert response.json()["id"] == job_id


def test_job_read_denies_missing_job_read_permission(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        permission=permissions.AUDIT_READ,
        scope="/sftp/customer-a",
    )

    response = request(client, "GET", f"/jobs/{job_id}", headers=headers)

    assert response.status_code == 403


def test_job_read_denies_scope_mismatch(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/customer-b")

    response = request(client, "GET", f"/jobs/{job_id}", headers=headers)

    assert response.status_code == 403


def test_job_read_denies_end_user_principal(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _action_id = create_persisted_job_action(session_factory)
    with session_factory() as session:
        PrincipalRepository(session).create(principal_type="end_user", username="sftp_vendor_1")
        session.commit()

    response = request(
        client,
        "GET",
        f"/jobs/{job_id}",
        headers={DEVELOPMENT_PRINCIPAL_HEADER: "sftp_vendor_1"},
    )

    assert response.status_code == 403


def test_job_read_denies_revoked_assignment(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        scope="/sftp/customer-a",
        revoke_assignment=True,
    )

    response = request(client, "GET", f"/jobs/{job_id}", headers=headers)

    assert response.status_code == 403


def test_job_read_denies_inactive_principal(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        scope="/sftp/customer-a",
        is_active=False,
    )

    response = request(client, "GET", f"/jobs/{job_id}", headers=headers)

    assert response.status_code == 403


def test_job_read_denies_inactive_role(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        scope="/sftp/customer-a",
        role_active=False,
    )

    response = request(client, "GET", f"/jobs/{job_id}", headers=headers)

    assert response.status_code == 403


def test_job_read_denies_unknown_principal(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _action_id = create_persisted_job_action(session_factory)

    response = request(
        client,
        "GET",
        f"/jobs/{job_id}",
        headers={DEVELOPMENT_PRINCIPAL_HEADER: "missing"},
    )

    assert response.status_code == 401


def test_job_read_denies_multi_scope_job_when_any_scope_is_unauthorized(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _customer_a_action_id, _customer_b_action_id = create_scoped_job_actions(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/customer-a")

    response = request(client, "GET", f"/jobs/{job_id}", headers=headers)

    assert response.status_code == 403
    assert "customer-b" not in response.text


def test_job_read_does_not_change_job_or_action_state(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/customer-a")

    response = request(client, "GET", f"/jobs/{job_id}", headers=headers)

    assert response.status_code == 200
    with session_factory() as session:
        job = JobRepository(session).get(job_id)
        action = JobActionRepository(session).get(action_id)
        assert job is not None
        assert action is not None
        assert job.status == "pending"
        assert action.approved is False
        assert action.apply_status == "pending"
        assert action.execution_attempts == 0


@pytest.mark.parametrize("legacy_actor", [False, True])
def test_job_action_api_approves_and_reapproves_without_execution(
    legacy_actor: bool,
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    def forbidden_primitive(*args: object, **kwargs: object) -> object:
        raise AssertionError("approval API must not execute Linux primitives")

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_group", forbidden_primitive)
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permissions(
        session_factory, username="operator", granted_permissions=(permissions.JOB_APPROVE, permissions.JOB_REAPPROVE))

    approve_response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"reason": "ticket-123", **({"actor": "spoofed-approver"} if legacy_actor else {})},
        headers=headers,
    )
    reapprove_response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/reapprove",
        json={"reason": "ticket-456", **({"actor": "spoofed-lead"} if legacy_actor else {})},
        headers=headers,
    )

    assert approve_response.status_code == 200
    assert reapprove_response.status_code == 200
    approved = approve_response.json()["action"]
    reapproved = reapprove_response.json()["action"]
    assert approved["approved"] is True
    assert approved["approved_by"] == "operator"
    assert approved["approval_reason"] == "ticket-123"
    assert approved["apply_status"] == "approved"
    assert approved["execution_attempts"] == 0
    assert reapproved["approved_by"] == "operator"
    assert reapproved["approval_reason"] == "ticket-456"
    with session_factory() as session:
        events = AuditEventRepository(session).list()
        assert [event.action for event in events][-2:] == [
            "apply_approval_recorded",
            "apply_approval_changed",
        ]
        assert [event.actor for event in events][-2:] == ["operator", "operator"]


def test_job_action_approval_ignores_legacy_actor_and_requires_reason(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(session_factory, permission=permissions.JOB_APPROVE)

    blank_legacy_actor = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"actor": " ", "reason": "ticket-123"},
        headers=headers,
    )
    missing_reason = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"actor": "operator", "reason": " "},
        headers=headers,
    )

    assert blank_legacy_actor.status_code == 200
    assert blank_legacy_actor.json()["action"]["approved_by"] == "operator"
    assert missing_reason.status_code == 422


def test_job_action_approval_allows_parent_scope_assignment(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        permission=permissions.JOB_APPROVE,
        scope="/sftp/customer-a",
    )

    response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"actor": "operator", "reason": "ticket-123"},
        headers=headers,
    )

    assert response.status_code == 200
    action = response.json()["action"]
    assert action["approved"] is True
    assert action["approved_by"] == "operator"
    assert action["approval_reason"] == "ticket-123"
    assert action["planned_action_hash"]


def test_job_action_approval_allows_unscoped_action_from_authorized_scoped_job(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, _scoped_action_id, unscoped_action_id = create_mixed_scoped_unscoped_job_actions(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        permission=permissions.JOB_APPROVE,
        scope="/sftp/customer-a",
    )

    response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{unscoped_action_id}/approve",
        json={"actor": "operator", "reason": "ticket-123"},
        headers=headers,
    )

    assert response.status_code == 200
    assert response.json()["action"]["id"] == unscoped_action_id
    assert response.json()["action"]["approved"] is True


def assert_job_action_unapproved(session_factory: sessionmaker[Session], action_id: str) -> None:
    with session_factory() as session:
        action = JobActionRepository(session).get(action_id)
        assert action is not None
        assert action.approved is False
        assert action.approved_by is None
        assert action.approval_reason is None
        assert action.apply_status == "pending"
        assert action.execution_attempts == 0


def test_job_action_approval_denies_missing_job_approve_permission_without_state_change(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        permission=permissions.JOB_READ,
        scope="/sftp/customer-a",
    )

    response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"actor": "operator", "reason": "ticket-123"},
        headers=headers,
    )

    assert response.status_code == 403
    assert_job_action_unapproved(session_factory, action_id)


def test_job_action_approval_denies_scope_mismatch_without_state_change(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        permission=permissions.JOB_APPROVE,
        scope="/sftp/customer-b",
    )

    response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"actor": "operator", "reason": "ticket-123"},
        headers=headers,
    )

    assert response.status_code == 403
    assert_job_action_unapproved(session_factory, action_id)


def test_job_action_approval_denies_end_user_without_state_change(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    with session_factory() as session:
        PrincipalRepository(session).create(principal_type="end_user", username="sftp_vendor_1")
        session.commit()

    response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"actor": "operator", "reason": "ticket-123"},
        headers={DEVELOPMENT_PRINCIPAL_HEADER: "sftp_vendor_1"},
    )

    assert response.status_code == 403
    assert_job_action_unapproved(session_factory, action_id)


def test_job_action_approval_denies_revoked_assignment_without_state_change(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        permission=permissions.JOB_APPROVE,
        scope="/sftp/customer-a",
        revoke_assignment=True,
    )

    response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"actor": "operator", "reason": "ticket-123"},
        headers=headers,
    )

    assert response.status_code == 403
    assert_job_action_unapproved(session_factory, action_id)


def test_job_action_approval_denies_inactive_principal_without_state_change(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        permission=permissions.JOB_APPROVE,
        scope="/sftp/customer-a",
        is_active=False,
    )

    response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"actor": "operator", "reason": "ticket-123"},
        headers=headers,
    )

    assert response.status_code == 403
    assert_job_action_unapproved(session_factory, action_id)


def test_job_action_approval_denies_inactive_role_without_state_change(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        permission=permissions.JOB_APPROVE,
        scope="/sftp/customer-a",
        role_active=False,
    )

    response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"actor": "operator", "reason": "ticket-123"},
        headers=headers,
    )

    assert response.status_code == 403
    assert_job_action_unapproved(session_factory, action_id)


def test_job_action_approval_denies_unknown_principal_without_state_change(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)

    response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"actor": "operator", "reason": "ticket-123"},
        headers={DEVELOPMENT_PRINCIPAL_HEADER: "missing"},
    )

    assert response.status_code == 401
    assert_job_action_unapproved(session_factory, action_id)


def test_job_action_response_redacts_secret_like_parameters(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory() as session:
        job = JobRepository(session).create(kind="manual_review", dry_run=False)
        action = PlannedAction(
            kind=ActionKind.SET_SELINUX_CONTEXT,
            description="Future unsupported SELinux context update",
            parameters={
                "path": "/sftp/customer-a",
                "context": "system_u:object_r:ssh_home_t:s0",
                "resource_scope": "/sftp/customer-a",
                "private_key_reference": "secret://identity",
                "password": "not-supported",
                "reference": "secret://alternate",
                "raw_material": "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-real\n-----END OPENSSH PRIVATE KEY-----",
                "nested": {"secret_value": "hidden"},
            },
        )
        (job_action,) = ApplyService(
            executor=object(),
            managed_roots=(),
            real_execution_enabled=False,
        ).create_persistent_actions(
            job_id=job.id,
            plan=ActionPlan(actions=(action,), dry_run=True),
            repository=JobActionRepository(session),
        )
        session.commit()
        job_id = job.id
        action_id = job_action.id

    headers = create_principal_with_admin_permission(session_factory, scope="/sftp/customer-a")
    response = request(client, "GET", f"/jobs/{job_id}/actions/{action_id}", headers=headers)
    approve_response = request(
        client,
        "POST",
        f"/jobs/{job_id}/actions/{action_id}/approve",
        json={"actor": "operator", "reason": "review future unsupported action"},
        headers=create_principal_with_admin_permission(
            session_factory,
            username="unsupported-approver",
            permission=permissions.JOB_APPROVE,
            scope="/sftp/customer-a",
        ),
    )

    assert response.status_code == 200
    assert approve_response.status_code == 200
    parameters = response.json()["parameters"]
    assert parameters["private_key_reference"] == "<redacted>"
    assert parameters["password"] == "<redacted>"
    assert parameters["reference"] == "<redacted>"
    assert parameters["raw_material"] == "<redacted>"
    assert parameters["nested"]["secret_value"] == "<redacted>"
    assert "secret://identity" not in str(response.json())
    assert "OPENSSH PRIVATE KEY" not in str(response.json())
    approved_action = approve_response.json()["action"]
    assert approved_action["approved"] is True
    assert approved_action["apply_status"] == "approved"
    assert approved_action["execution_attempts"] == 0


def test_job_action_response_preserves_operational_review_parameters(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory() as session:
        job = JobRepository(session).create(kind="manual_review", dry_run=False)
        action = PlannedAction(
            kind=ActionKind.SET_DEFAULT_ACL,
            description="Set default ACL",
            parameters={
                "path": "/srv/sftp/customer-a/inbound",
                "group_name": "sftp_customer_a_upload",
                "permissions": "rwx",
                "secretariat_note": "non-secret operational review text",
            },
        )
        (job_action,) = ApplyService(
            executor=object(),
            managed_roots=("/srv/sftp", "/srv/sftp/customer-a"),
            real_execution_enabled=False,
        ).create_persistent_actions(
            job_id=job.id,
            plan=ActionPlan(actions=(action,), dry_run=True),
            repository=JobActionRepository(session),
        )
        session.commit()
        job_id = job.id
        action_id = job_action.id

    headers = create_principal_with_admin_permission(session_factory, scope="/srv/sftp/customer-a")
    response = request(client, "GET", f"/jobs/{job_id}/actions/{action_id}", headers=headers)

    assert response.status_code == 200
    assert response.json()["parameters"] == {
        "path": "/srv/sftp/customer-a/inbound",
        "group_name": "sftp_customer_a_upload",
        "permissions": "rwx",
        "secretariat_note": "non-secret operational review text",
    }


def test_create_plan_job_can_target_single_user(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username="single-user-access-state-admin",
    )
    user = request(client, "POST", "/users", json={"username": "alice"}, headers=access_state_headers).json()
    role = request(
        client,
        "POST",
        "/roles",
        json={"name": "customer_a_upload", "linux_group": "sftp_customer_a_upload"},
        headers=access_state_headers,
    ).json()
    request(client, "POST", f"/users/{user['id']}/roles/{role['id']}", headers=access_state_headers)
    desired_state_headers = create_desired_state_admin_headers(
        session_factory,
        username="single-user-desired-state-admin",
    )
    folder = request(
        client,
        "POST",
        "/folders",
        json={
            "path": "/sftp/customer-a/inbound",
            "owner": "alice",
            "group": "sftp_customer_a_upload",
            "mode": 0o770,
        },
        headers=desired_state_headers,
    ).json()
    request(
        client,
        "POST",
        "/permission-grants",
        json={"role_id": role["id"], "folder_id": folder["id"], "permission": "write"},
        headers=desired_state_headers,
    )

    job_response = request(
        client,
        "POST",
        "/jobs/plan",
        json={"actor": "admin", "user_id": user["id"], "managed_root": "/sftp"},
        headers=create_principal_with_admin_permissions(
            session_factory,
            username="planner",
            granted_permissions=(permissions.JOB_CREATE, permissions.RECONCILE_PLAN_READ),
            scope="/sftp",
        ),
    )

    assert job_response.status_code == 201
    job = job_response.json()
    assert job["kind"] == "plan_policy"
    assert job["status"] == "succeeded"
    assert len(job["result"]["actions"]) == 5


def persisted_job_and_action_counts(session_factory: sessionmaker[Session]) -> tuple[int, int]:
    """Return current persisted job and durable action counts."""
    with session_factory() as session:
        return (
            len(JobRepository(session).list()),
            session.scalar(select(func.count()).select_from(JobAction)) or 0,
        )


def desired_state_counts(session_factory: sessionmaker[Session]) -> tuple[int, int]:
    """Return persisted folder and permission-grant counts."""
    with session_factory() as session:
        return (
            session.scalar(select(func.count()).select_from(Folder)) or 0,
            session.scalar(select(func.count()).select_from(PermissionGrant)) or 0,
        )


def access_state_counts(session_factory: sessionmaker[Session]) -> tuple[int, int, int]:
    """Return persisted managed-user, access-role, and membership counts."""
    with session_factory() as session:
        return (
            session.scalar(select(func.count()).select_from(User)) or 0,
            session.scalar(select(func.count()).select_from(Role)) or 0,
            session.scalar(select(func.count()).select_from(user_roles)) or 0,
        )


def key_metadata_counts(session_factory: sessionmaker[Session]) -> tuple[int, int]:
    """Return persisted inbound and service identity key counts."""
    with session_factory() as session:
        return (
            session.scalar(select(func.count()).select_from(InboundAuthorizedKey)) or 0,
            session.scalar(select(func.count()).select_from(ServiceAccountIdentityKey)) or 0,
        )


def create_grant_backed_access_state(
    client: TestClient,
    session_factory: sessionmaker[Session],
    *,
    customer: str,
    assign_member: bool = True,
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    """Create one user, access role, and grant-backed folder scope."""
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username=f"customer-{customer}-setup-access-state-admin",
    )
    desired_state_headers = create_desired_state_admin_headers(
        session_factory,
        username=f"customer-{customer}-setup-desired-state-admin",
    )
    user = request(
        client,
        "POST",
        "/users",
        json={"username": f"user_{customer}"},
        headers=access_state_headers,
    ).json()
    role = request(
        client,
        "POST",
        "/roles",
        json={"name": f"customer_{customer}_upload", "linux_group": f"sftp_customer_{customer}_upload"},
        headers=access_state_headers,
    ).json()
    folder = request(
        client,
        "POST",
        "/folders",
        json={
            "path": f"/sftp/customer-{customer}/inbound",
            "owner": f"user_{customer}",
            "group": f"sftp_customer_{customer}_upload",
            "mode": 0o770,
        },
        headers=desired_state_headers,
    ).json()
    request(
        client,
        "POST",
        "/permission-grants",
        json={"role_id": role["id"], "folder_id": folder["id"], "permission": "write"},
        headers=desired_state_headers,
    )
    if assign_member:
        request(
            client,
            "POST",
            f"/users/{user['id']}/roles/{role['id']}",
            headers=access_state_headers,
        )
    return user, role, folder


def create_readiness_user(session_factory: sessionmaker[Session], *, with_key: bool = True) -> str:
    """Create one desired managed user with root and inbound key metadata."""
    with session_factory() as session:
        folder = Folder(path="/sftp/alice", owner="alice", group="sftp_users", mode=0o750)
        user = User(username="alice", sftp_root_folder=folder)
        session.add_all((folder, user))
        session.flush()
        if with_key:
            session.add(
                InboundAuthorizedKey(
                    user_id=user.id,
                    public_key=PUBLIC_KEY,
                    fingerprint="SHA256:client",
                )
            )
        session.commit()
        return user.id


def test_user_readiness_api_returns_structured_healthy_assessment(
    inventory_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_readiness_user(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        username="readiness-reader",
        permission=permissions.PRINCIPAL_READ,
        scope="/sftp",
    )

    response = request(inventory_client, "GET", f"/users/{user_id}/readiness", headers=headers)

    assert response.status_code == 200
    readiness = response.json()
    assert readiness["user_id"] == user_id
    assert readiness["username"] == "alice"
    assert readiness["overall_status"] == "healthy"
    assert {item["name"] for item in readiness["checks"]} == {
        "desired_user",
        "linux_user",
        "group_memberships",
        "managed_root_configured",
        "managed_root",
        "acl",
        "default_acl",
        "inbound_key_metadata",
        "authorized_keys_inventory",
        "outstanding_drift",
        "reconciliation_plan",
        "pending_approvals",
    }
    assert all(item["issue_type"] is None for item in readiness["checks"])
    assert all(item["remediation_hint"] is None for item in readiness["checks"])


@pytest.mark.parametrize("denial_case", ["scope_mismatch", "end_user", "revoked_assignment", "inactive_principal"])
def test_user_readiness_api_denies_unauthorized_principals_before_inventory(
    denial_case: str,
    session_factory: sessionmaker[Session],
) -> None:
    inventory_executor = FakeInventoryExecutor()
    client = TestClient(
        create_app(session_factory=session_factory, managed_root="/sftp", inventory_executor=inventory_executor)
    )
    user_id = create_readiness_user(session_factory)

    response = request(
        client,
        "GET",
        f"/users/{user_id}/readiness",
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.PRINCIPAL_READ,
            requested_scope="/sftp/alice",
        ),
    )

    assert response.status_code == 403
    assert inventory_executor.commands == []


def test_user_next_steps_api_returns_read_only_metadata_entry_guidance_without_persistence(
    inventory_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_readiness_user(session_factory, with_key=False)
    headers = create_principal_with_admin_permission(
        session_factory,
        username="next-steps-reader",
        permission=permissions.PRINCIPAL_READ,
        scope="/sftp",
    )
    before_counts = persisted_job_and_action_counts(session_factory)

    response = request(inventory_client, "GET", f"/users/{user_id}/next-steps", headers=headers)

    assert response.status_code == 200
    assert response.json() == {
        "user_id": user_id,
        "username": "alice",
        "next_steps": [
            {
                "step_type": "metadata_entry",
                "issue_type": "missing_key_metadata",
                "title": "Inbound key metadata missing",
                "description": "No enabled inbound SSH key metadata is configured for the managed account.",
                "recommended_action": (
                    "Add approved inbound public-key metadata if this account should accept inbound access."
                ),
                "related_user_id": user_id,
                "related_username": "alice",
                "related_scope": "/sftp/alice",
                "severity": "warning",
                "status": "warning",
                "suggested_route": f"/users/{user_id}/authorized-keys",
                "action_descriptor": {
                    "action_type": "open_key_metadata",
                    "label": "Open authorized keys",
                    "method": "GET",
                    "route": f"/users/{user_id}/authorized-keys",
                    "query_params": {},
                    "body_template": None,
                    "creates_state": False,
                    "executes_linux": False,
                    "requires_confirmation": False,
                    "required_permission": "authorized_key.read",
                },
                "creates_state": False,
                "executes_linux": False,
            }
        ],
    }
    assert persisted_job_and_action_counts(session_factory) == before_counts


def test_user_next_steps_api_returns_empty_steps_for_healthy_user(
    inventory_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_readiness_user(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        username="healthy-next-steps-reader",
        permission=permissions.PRINCIPAL_READ,
        scope="/sftp",
    )

    response = request(inventory_client, "GET", f"/users/{user_id}/next-steps", headers=headers)

    assert response.status_code == 200
    assert response.json() == {"user_id": user_id, "username": "alice", "next_steps": []}


@pytest.mark.parametrize("denial_case", ["scope_mismatch", "end_user", "revoked_assignment", "inactive_principal"])
def test_user_next_steps_api_denies_unauthorized_principals_before_inventory(
    denial_case: str,
    session_factory: sessionmaker[Session],
) -> None:
    inventory_executor = FakeInventoryExecutor()
    client = TestClient(
        create_app(session_factory=session_factory, managed_root="/sftp", inventory_executor=inventory_executor)
    )
    user_id = create_readiness_user(session_factory)

    response = request(
        client,
        "GET",
        f"/users/{user_id}/next-steps",
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.PRINCIPAL_READ,
            requested_scope="/sftp/alice",
        ),
    )

    assert response.status_code == 403
    assert inventory_executor.commands == []


def test_fleet_readiness_api_returns_lightweight_visible_summaries(
    inventory_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_readiness_user(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        username="fleet-readiness-reader",
        permission=permissions.PRINCIPAL_READ,
        scope="/sftp",
    )

    response = request(inventory_client, "GET", "/users/readiness", headers=headers)

    assert response.status_code == 200
    assert response.json() == {
        "summary": {"healthy": 1, "warning": 0, "failed": 0, "unknown": 0, "issue_counts": {}},
        "users": [
            {
                "user_id": user_id,
                "username": "alice",
                "overall_status": "healthy",
                "blocking_issue_count": 0,
                "warning_count": 0,
                "pending_action_count": 0,
                "pending_approval_count": 0,
                "managed_root": "/sftp/alice",
            }
        ],
    }


def test_fleet_readiness_api_filters_rows_but_keeps_visible_totals(
    inventory_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_readiness_user(session_factory, with_key=False)
    headers = create_principal_with_admin_permission(
        session_factory,
        username="fleet-readiness-filter-reader",
        permission=permissions.PRINCIPAL_READ,
        scope="/sftp",
    )

    warning = request(inventory_client, "GET", "/users/readiness?status=warning", headers=headers)
    healthy = request(inventory_client, "GET", "/users/readiness?status=healthy", headers=headers)
    attention = request(inventory_client, "GET", "/users/readiness?needs_attention=true", headers=headers)

    assert warning.status_code == 200
    assert warning.json()["summary"] == {
        "healthy": 0,
        "warning": 1,
        "failed": 0,
        "unknown": 0,
        "issue_counts": {"missing_key_metadata": 1},
    }
    assert [item["username"] for item in warning.json()["users"]] == ["alice"]
    assert healthy.json()["summary"] == warning.json()["summary"]
    assert healthy.json()["users"] == []
    assert [item["username"] for item in attention.json()["users"]] == ["alice"]


def test_fleet_readiness_api_filters_unauthorized_users_from_rows_and_totals(
    inventory_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    create_readiness_user(session_factory)
    with session_factory() as session:
        session.add(User(username="bob"))
        session.commit()
    headers = create_principal_with_admin_permission(
        session_factory,
        username="alice-fleet-readiness-reader",
        permission=permissions.PRINCIPAL_READ,
        scope="/sftp/alice",
    )

    response = request(inventory_client, "GET", "/users/readiness", headers=headers)

    assert response.status_code == 200
    assert response.json()["summary"] == {
        "healthy": 1,
        "warning": 0,
        "failed": 0,
        "unknown": 0,
        "issue_counts": {},
    }
    assert [item["username"] for item in response.json()["users"]] == ["alice"]
    assert "bob" not in response.text


@pytest.mark.parametrize(
    ("denial_case", "expected_status"),
    [
        ("end_user", 200),
        ("revoked_assignment", 200),
        ("inactive_principal", 403),
    ],
)
def test_fleet_readiness_api_denied_principals_receive_no_data_or_inventory_access(
    denial_case: str,
    expected_status: int,
    session_factory: sessionmaker[Session],
) -> None:
    inventory_executor = FakeInventoryExecutor()
    client = TestClient(
        create_app(session_factory=session_factory, managed_root="/sftp", inventory_executor=inventory_executor)
    )
    create_readiness_user(session_factory)

    response = request(
        client,
        "GET",
        "/users/readiness",
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.PRINCIPAL_READ,
            requested_scope="/sftp/alice",
        ),
    )

    assert response.status_code == expected_status
    if response.status_code == 200:
        assert response.json() == {
            "summary": {"healthy": 0, "warning": 0, "failed": 0, "unknown": 0, "issue_counts": {}},
            "users": [],
        }
    assert inventory_executor.commands == []


def test_fleet_workflows_api_returns_healthy_visible_summary(
    inventory_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_readiness_user(session_factory)
    headers = create_principal_with_admin_permission(
        session_factory,
        username="fleet-workflow-reader",
        permission=permissions.PRINCIPAL_READ,
        scope="/sftp",
    )

    response = request(inventory_client, "GET", "/users/workflows", headers=headers)

    assert response.status_code == 200
    assert response.json() == {
        "totals": {
            "users_needing_attention": 0,
            "users_with_pending_approvals": 0,
            "users_with_reconciliation_needed": 0,
            "healthy_users": 1,
        },
        "issue_counts": {},
        "action_counts": {},
        "users": [
            {
                "user_id": user_id,
                "username": "alice",
                "overall_status": "healthy",
                "issue_count": 0,
                "next_step_count": 0,
                "top_issue_type": None,
                "top_action_type": None,
                "priority": "low",
            }
        ],
    }


def test_fleet_workflows_api_filters_rows_but_keeps_visible_totals_without_persistence(
    inventory_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_readiness_user(session_factory, with_key=False)
    headers = create_principal_with_admin_permission(
        session_factory,
        username="fleet-workflow-filter-reader",
        permission=permissions.PRINCIPAL_READ,
        scope="/sftp",
    )
    before_counts = persisted_job_and_action_counts(session_factory)

    warning = request(inventory_client, "GET", "/users/workflows?status=warning", headers=headers)
    action = request(
        inventory_client,
        "GET",
        "/users/workflows?action_type=open_key_metadata",
        headers=headers,
    )
    issue = request(
        inventory_client,
        "GET",
        "/users/workflows?issue_type=missing_key_metadata",
        headers=headers,
    )
    healthy = request(inventory_client, "GET", "/users/workflows?status=healthy", headers=headers)

    assert warning.status_code == 200
    assert warning.json()["totals"] == {
        "users_needing_attention": 1,
        "users_with_pending_approvals": 0,
        "users_with_reconciliation_needed": 0,
        "healthy_users": 0,
    }
    assert warning.json()["issue_counts"] == {"missing_key_metadata": 1}
    assert warning.json()["action_counts"] == {"open_key_metadata": 1}
    assert warning.json()["users"] == [
        {
            "user_id": user_id,
            "username": "alice",
            "overall_status": "warning",
            "issue_count": 1,
            "next_step_count": 1,
            "top_issue_type": "missing_key_metadata",
            "top_action_type": "open_key_metadata",
            "priority": "low",
        }
    ]
    assert action.json() == warning.json()
    assert issue.json() == warning.json()
    assert healthy.json()["totals"] == warning.json()["totals"]
    assert healthy.json()["issue_counts"] == warning.json()["issue_counts"]
    assert healthy.json()["action_counts"] == warning.json()["action_counts"]
    assert healthy.json()["users"] == []
    assert persisted_job_and_action_counts(session_factory) == before_counts


def test_fleet_workflows_api_filters_unauthorized_users_from_rows_and_totals(
    inventory_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    create_readiness_user(session_factory)
    with session_factory() as session:
        session.add(User(username="bob"))
        session.commit()
    headers = create_principal_with_admin_permission(
        session_factory,
        username="alice-fleet-workflow-reader",
        permission=permissions.PRINCIPAL_READ,
        scope="/sftp/alice",
    )

    response = request(inventory_client, "GET", "/users/workflows", headers=headers)

    assert response.status_code == 200
    assert response.json()["totals"] == {
        "users_needing_attention": 0,
        "users_with_pending_approvals": 0,
        "users_with_reconciliation_needed": 0,
        "healthy_users": 1,
    }
    assert [item["username"] for item in response.json()["users"]] == ["alice"]
    assert "bob" not in response.text


@pytest.mark.parametrize(
    ("denial_case", "expected_status"),
    [
        ("end_user", 200),
        ("revoked_assignment", 200),
        ("inactive_principal", 403),
    ],
)
def test_fleet_workflows_api_denied_principals_receive_no_data_or_inventory_access(
    denial_case: str,
    expected_status: int,
    session_factory: sessionmaker[Session],
) -> None:
    inventory_executor = FakeInventoryExecutor()
    client = TestClient(
        create_app(session_factory=session_factory, managed_root="/sftp", inventory_executor=inventory_executor)
    )
    create_readiness_user(session_factory)

    response = request(
        client,
        "GET",
        "/users/workflows",
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.PRINCIPAL_READ,
            requested_scope="/sftp/alice",
        ),
    )

    assert response.status_code == expected_status
    if response.status_code == 200:
        assert response.json() == {
            "totals": {
                "users_needing_attention": 0,
                "users_with_pending_approvals": 0,
                "users_with_reconciliation_needed": 0,
                "healthy_users": 0,
            },
            "issue_counts": {},
            "action_counts": {},
            "users": [],
        }
    assert inventory_executor.commands == []


def test_job_creation_allows_parent_scope_and_preserves_dry_run_persistence(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    headers = create_principal_with_admin_permissions(
        session_factory,
        username="parent-scope-planner",
        granted_permissions=(permissions.JOB_CREATE, permissions.RECONCILE_PLAN_READ),
        scope="/sftp",
    )

    response = request(
        client,
        "POST",
        "/jobs/preview-apply",
        json={"actor": "spoofed-planner", "managed_root": "/sftp/customer-a"},
        headers=headers,
    )

    assert response.status_code == 201
    assert response.json()["status"] == "succeeded"
    assert response.json()["payload"]["managed_root"] == "/sftp/customer-a"
    # Dry-run job routes predate durable approval actions and intentionally do
    # not create JobAction rows. The controlled apply persistence flow does.
    assert persisted_job_and_action_counts(session_factory) == (1, 0)
    with session_factory() as session:
        events = AuditEventRepository(session).list()
        assert events[0].action == "job_created"
        assert events[0].actor == "parent-scope-planner"


@pytest.mark.parametrize(
    "denial_case",
    [
        "missing_principal",
        "unknown_principal",
        "inactive_principal",
        "end_user",
        "missing_job_create",
        "missing_reconcile_plan_read",
        "scope_mismatch",
        "revoked_assignment",
        "inactive_role",
    ],
)
def test_job_creation_denial_does_not_persist_or_execute(
    denial_case: str,
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    def forbidden_create_job(*args: object, **kwargs: object) -> object:
        raise AssertionError("denied job creation must not reach JobService.create_job")

    monkeypatch.setattr("sftp_access_manager.worker.jobs.JobService.create_job", forbidden_create_job)
    if denial_case == "missing_principal":
        headers = None
    elif denial_case == "unknown_principal":
        headers = {DEVELOPMENT_PRINCIPAL_HEADER: "unknown-planner"}
    elif denial_case == "end_user":
        with session_factory() as session:
            PrincipalRepository(session).create(principal_type="end_user", username="end-user-planner")
            session.commit()
        headers = {DEVELOPMENT_PRINCIPAL_HEADER: "end-user-planner"}
    else:
        granted_permissions = (permissions.JOB_CREATE, permissions.RECONCILE_PLAN_READ)
        scope = "/sftp/customer-a"
        is_active = True
        role_active = True
        revoke_assignment = False
        if denial_case == "inactive_principal":
            is_active = False
        elif denial_case == "missing_job_create":
            granted_permissions = (permissions.RECONCILE_PLAN_READ,)
        elif denial_case == "missing_reconcile_plan_read":
            granted_permissions = (permissions.JOB_CREATE,)
        elif denial_case == "scope_mismatch":
            scope = "/sftp/customer-b"
        elif denial_case == "revoked_assignment":
            revoke_assignment = True
        elif denial_case == "inactive_role":
            role_active = False
        headers = create_principal_with_admin_permissions(
            session_factory,
            username=f"{denial_case}-planner",
            granted_permissions=granted_permissions,
            scope=scope,
            is_active=is_active,
            role_active=role_active,
            revoke_assignment=revoke_assignment,
        )

    response = request(
        client,
        "POST",
        "/jobs/plan",
        json={"managed_root": "/sftp/customer-a"},
        headers=headers,
    )

    assert response.status_code in {401, 403}
    assert persisted_job_and_action_counts(session_factory) == (0, 0)


@pytest.mark.parametrize("endpoint", ["/jobs/plan", "/jobs/preview-apply"])
def test_job_creation_endpoints_require_current_principal(
    endpoint: str,
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    response = request(client, "POST", endpoint, json={"managed_root": "/sftp"})

    assert response.status_code == 401
    assert persisted_job_and_action_counts(session_factory) == (0, 0)


def test_effective_access_endpoints_explain_direct_role_based_access(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username="effective-access-state-admin",
    )
    user = request(client, "POST", "/users", json={"username": "alice"}, headers=access_state_headers).json()
    role = request(
        client,
        "POST",
        "/roles",
        json={"name": "customer_a_upload", "linux_group": "sftp_customer_a_upload"},
        headers=access_state_headers,
    ).json()
    request(client, "POST", f"/users/{user['id']}/roles/{role['id']}", headers=access_state_headers)
    desired_state_headers = create_desired_state_admin_headers(
        session_factory,
        username="effective-access-desired-state-admin",
    )
    folder = request(
        client,
        "POST",
        "/folders",
        json={
            "path": "/sftp/customer-a/inbound",
            "owner": "alice",
            "group": "sftp_customer_a_upload",
            "mode": 0o770,
        },
        headers=desired_state_headers,
    ).json()
    request(
        client,
        "POST",
        "/permission-grants",
        json={"role_id": role["id"], "folder_id": folder["id"], "permission": "write"},
        headers=desired_state_headers,
    )

    headers = create_principal_with_admin_permission(
        session_factory,
        username="access-reader",
        permission=permissions.EFFECTIVE_ACCESS_READ,
        scope="/sftp",
    )
    user_access = request(client, "GET", f"/effective-access/users/{user['id']}", headers=headers).json()
    folder_access = request(client, "GET", f"/effective-access/folders/{folder['id']}", headers=headers).json()
    explanation = request(
        client,
        "GET",
        f"/effective-access/users/{user['id']}/folders/{folder['id']}",
        headers=headers,
    ).json()

    expected_reason = (
        "alice has write access to /sftp/customer-a/inbound because "
        "alice has role customer_a_upload and role customer_a_upload has "
        "write grant on that folder"
    )
    assert user_access == [
        {
            "folder_id": folder["id"],
            "path": "/sftp/customer-a/inbound",
            "permission": "write",
            "roles": ["customer_a_upload"],
            "explanations": [expected_reason],
        }
    ]
    assert folder_access == [
        {
            "user_id": user["id"],
            "username": "alice",
            "permission": "write",
            "roles": ["customer_a_upload"],
            "explanations": [expected_reason],
        }
    ]
    assert explanation == {
        "user_id": user["id"],
        "username": "alice",
        "folder_id": folder["id"],
        "path": "/sftp/customer-a/inbound",
        "has_access": True,
        "permission": "write",
        "roles": ["customer_a_upload"],
        "explanations": [expected_reason],
        "message": expected_reason,
    }


def test_user_effective_access_filters_relationships_outside_principal_scope(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username="filtered-effective-access-state-admin",
    )
    user = request(client, "POST", "/users", json={"username": "alice"}, headers=access_state_headers).json()
    desired_state_headers = create_desired_state_admin_headers(
        session_factory,
        username="filtered-effective-access-desired-state-admin",
    )
    folders = []
    for customer in ("a", "b"):
        role = request(
            client,
            "POST",
            "/roles",
            json={"name": f"customer_{customer}_upload", "linux_group": f"sftp_customer_{customer}_upload"},
            headers=access_state_headers,
        ).json()
        request(client, "POST", f"/users/{user['id']}/roles/{role['id']}", headers=access_state_headers)
        folder = request(
            client,
            "POST",
            "/folders",
            json={
                "path": f"/sftp/customer-{customer}/inbound",
                "owner": "alice",
                "group": f"sftp_customer_{customer}_upload",
                "mode": 0o770,
            },
            headers=desired_state_headers,
        ).json()
        request(
            client,
            "POST",
            "/permission-grants",
            json={"role_id": role["id"], "folder_id": folder["id"], "permission": "write"},
            headers=desired_state_headers,
        )
        folders.append(folder)
    headers = create_principal_with_admin_permission(
        session_factory,
        username="customer-a-effective-access-reader",
        permission=permissions.EFFECTIVE_ACCESS_READ,
        scope="/sftp/customer-a",
    )

    response = request(client, "GET", f"/effective-access/users/{user['id']}", headers=headers)

    assert response.status_code == 200
    assert [access["path"] for access in response.json()] == ["/sftp/customer-a/inbound"]
    assert "/sftp/customer-b/inbound" not in response.text

    folder_response = request(client, "GET", f"/effective-access/folders/{folders[1]['id']}", headers=headers)
    explanation_response = request(
        client,
        "GET",
        f"/effective-access/users/{user['id']}/folders/{folders[1]['id']}",
        headers=headers,
    )
    assert folder_response.status_code == 403
    assert explanation_response.status_code == 403
    assert "customer_b_upload" not in explanation_response.text


def test_inventory_api_endpoints_return_mocked_read_only_inventory(
    inventory_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory() as session:
        root = Folder(path="/sftp/alice", owner="alice", group="sftp_users", mode=0o750)
        session.add(User(username="alice", sftp_root_folder=root))
        session.commit()
    headers = create_principal_with_admin_permission(
        session_factory,
        username="inventory-reader",
        permission=permissions.INVENTORY_READ,
        scope="/sftp",
    )
    users = request(inventory_client, "GET", "/inventory/users", headers=headers).json()
    groups = request(inventory_client, "GET", "/inventory/groups", headers=headers).json()
    filesystem = request(
        inventory_client,
        "GET",
        "/inventory/filesystem?path=/sftp/customer-a/inbound",
        headers=headers,
    ).json()
    acls = request(inventory_client, "GET", "/inventory/acls?path=/sftp/customer-a/inbound", headers=headers).json()
    managed_roots = request(inventory_client, "GET", "/inventory/managed-sftp-roots", headers=headers).json()
    selinux = request(
        inventory_client,
        "GET",
        "/inventory/selinux?path=/sftp/customer-a/inbound",
        headers=headers,
    ).json()
    authorized_keys = request(
        inventory_client,
        "GET",
        "/inventory/authorized-keys?username=alice",
        headers=headers,
    ).json()

    assert users == [
        {
            "username": "alice",
            "uid": 1001,
            "gid": 1001,
            "gecos": "Alice",
            "home": "/home/alice",
            "shell": "/sbin/nologin",
        }
    ]
    assert groups == [{"name": "sftp", "gid": 2000, "members": ["alice"]}]
    assert filesystem == {
        "path": "/sftp/customer-a/inbound",
        "file_type": "directory",
        "owner": "root",
        "group": "sftp",
        "mode": 0o770,
        "size": 4096,
    }
    assert acls[1] == {
        "path": "/sftp/customer-a/inbound",
        "entry_type": "group",
        "qualifier": "sftp_customer_a_upload",
        "permissions": "rwx",
        "default": False,
    }
    assert managed_roots == [
        {
            "user_id": managed_roots[0]["user_id"],
            "username": "alice",
            "folder_id": managed_roots[0]["folder_id"],
            "path": "/sftp/alice",
            "exists": True,
            "file_type": "directory",
            "owner": "alice",
            "group": "sftp_users",
            "mode": 0o750,
            "acls": [
                {
                    "path": "/sftp/alice",
                    "entry_type": "user",
                    "qualifier": None,
                    "permissions": "rwx",
                    "default": False,
                },
                {
                    "path": "/sftp/alice",
                    "entry_type": "group",
                    "qualifier": "sftp_users",
                    "permissions": "r-x",
                    "default": False,
                },
                {
                    "path": "/sftp/alice",
                    "entry_type": "group",
                    "qualifier": "sftp_users",
                    "permissions": "r-x",
                    "default": True,
                },
                {
                    "path": "/sftp/alice",
                    "entry_type": "mask",
                    "qualifier": None,
                    "permissions": "r-x",
                    "default": False,
                },
                {
                    "path": "/sftp/alice",
                    "entry_type": "other",
                    "qualifier": None,
                    "permissions": "---",
                    "default": False,
                },
            ],
            "acl_error": None,
        }
    ]
    assert selinux == {
        "enabled": True,
        "status": "enabled",
        "mode": "enforcing",
        "policy": "targeted",
        "path": "/sftp/customer-a/inbound",
        "context": "system_u:object_r:ssh_home_t:s0",
    }
    assert authorized_keys == {
        "username": "alice",
        "path": "/sftp/alice/.ssh/authorized_keys",
        "file_exists": True,
        "readable": True,
        "keys": [
            {
                "line_number": 1,
                "key_type": "ssh-ed25519",
                "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEapikeymaterial1234567890",
                "fingerprint": None,
                "comment": "Alice laptop",
            }
        ],
        "parse_errors": [],
    }


def test_inventory_path_read_allows_parent_scope_assignment(
    session_factory: sessionmaker[Session],
) -> None:
    inventory_executor = FakeInventoryExecutor()
    client = TestClient(
        create_app(session_factory=session_factory, managed_root="/sftp", inventory_executor=inventory_executor)
    )
    headers = create_principal_with_admin_permission(
        session_factory,
        username="customer-a-inventory-reader",
        permission=permissions.INVENTORY_READ,
        scope="/sftp/customer-a",
    )

    response = request(
        client,
        "GET",
        "/inventory/filesystem?path=/sftp/customer-a/inbound",
        headers=headers,
    )

    assert response.status_code == 200
    assert response.json()["path"] == "/sftp/customer-a/inbound"
    assert inventory_executor.commands == [
        ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/customer-a/inbound"),
    ]


@pytest.mark.parametrize(
    "denial_case",
    [
        "missing_principal",
        "unknown_principal",
        "inactive_principal",
        "end_user",
        "missing_permission",
        "scope_mismatch",
        "revoked_assignment",
        "inactive_role",
    ],
)
def test_inventory_read_denial_occurs_before_inventory_access(
    denial_case: str,
    session_factory: sessionmaker[Session],
) -> None:
    inventory_executor = FakeInventoryExecutor()
    client = TestClient(
        create_app(session_factory=session_factory, managed_root="/sftp", inventory_executor=inventory_executor)
    )

    response = request(
        client,
        "GET",
        "/inventory/users",
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.INVENTORY_READ,
        ),
    )

    assert response.status_code in {401, 403}
    assert inventory_executor.commands == []


def test_inventory_api_rejects_unsafe_paths(
    inventory_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    response = request(
        inventory_client,
        "GET",
        "/inventory/filesystem?path=/sftp/../etc",
        headers=create_principal_with_admin_permission(
            session_factory,
            username="unsafe-path-inventory-reader",
            permission=permissions.INVENTORY_READ,
            scope="/sftp",
        ),
    )

    assert response.status_code == 403
    assert "Traceback" not in response.text


def key_metadata_create_request(user_id: str, *, key_kind: str) -> tuple[str, dict[str, object]]:
    """Return one valid key metadata create request for an API test."""
    if key_kind == "inbound":
        return (
            f"/users/{user_id}/authorized-keys",
            {"public_key": PUBLIC_KEY, "fingerprint": "SHA256:client"},
        )
    return (
        f"/users/{user_id}/service-identity-keys",
        {
            "public_key": SECOND_PUBLIC_KEY,
            "private_key_reference": "secret://sftp/user_a/identity",
            "fingerprint": "SHA256:service",
        },
    )


def test_key_metadata_routes_allow_parent_scope_for_grant_backed_user(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user, _, _ = create_grant_backed_access_state(client, session_factory, customer="a")
    headers = create_key_metadata_admin_headers(
        session_factory,
        username="customer-a-key-admin",
        scope="/sftp/customer-a",
    )

    inbound_url, inbound_payload = key_metadata_create_request(str(user["id"]), key_kind="inbound")
    service_url, service_payload = key_metadata_create_request(str(user["id"]), key_kind="service")
    inbound = request(client, "POST", inbound_url, json=inbound_payload, headers=headers).json()
    service = request(client, "POST", service_url, json=service_payload, headers=headers).json()

    assert [key["id"] for key in request(client, "GET", inbound_url, headers=headers).json()] == [inbound["id"]]
    assert request(client, "GET", f"{inbound_url}/{inbound['id']}", headers=headers).json()["id"] == inbound["id"]
    assert [key["id"] for key in request(client, "GET", service_url, headers=headers).json()] == [service["id"]]
    assert request(client, "GET", f"{service_url}/{service['id']}", headers=headers).json()["id"] == service["id"]
    assert request(
        client,
        "PATCH",
        f"{inbound_url}/{inbound['id']}",
        json={"enabled": False},
        headers=headers,
    ).json()["enabled"] is False
    assert request(
        client,
        "PATCH",
        f"{service_url}/{service['id']}",
        json={"enabled": False},
        headers=headers,
    ).json()["enabled"] is False
    assert "private_key" not in service
    assert "private_key_material" not in service
    assert service["private_key_reference"] == "secret://sftp/user_a/identity"


def test_key_metadata_reads_do_not_leak_cross_scope_metadata(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user, _, _ = create_grant_backed_access_state(client, session_factory, customer="a")
    writer_headers = create_key_metadata_admin_headers(
        session_factory,
        username="customer-a-key-writer",
        scope="/sftp/customer-a",
    )
    inbound_url, inbound_payload = key_metadata_create_request(str(user["id"]), key_kind="inbound")
    service_url, service_payload = key_metadata_create_request(str(user["id"]), key_kind="service")
    inbound = request(client, "POST", inbound_url, json=inbound_payload, headers=writer_headers).json()
    service = request(client, "POST", service_url, json=service_payload, headers=writer_headers).json()
    reader_headers = create_principal_with_admin_permissions(
        session_factory,
        username="customer-b-key-reader",
        granted_permissions=(permissions.AUTHORIZED_KEY_READ, permissions.SERVICE_IDENTITY_KEY_READ),
        scope="/sftp/customer-b",
    )

    responses = (
        request(client, "GET", inbound_url, headers=reader_headers),
        request(client, "GET", f"{inbound_url}/{inbound['id']}", headers=reader_headers),
        request(client, "GET", service_url, headers=reader_headers),
        request(client, "GET", f"{service_url}/{service['id']}", headers=reader_headers),
    )

    assert all(response.status_code == 403 for response in responses)
    assert all("SHA256" not in response.text for response in responses)
    assert all("secret://" not in response.text for response in responses)


@pytest.mark.parametrize("key_kind", ["inbound", "service"])
@pytest.mark.parametrize(
    "denial_case",
    [
        "missing_principal",
        "unknown_principal",
        "inactive_principal",
        "end_user",
        "missing_permission",
        "scope_mismatch",
        "revoked_assignment",
        "inactive_role",
    ],
)
def test_key_metadata_creation_denial_does_not_modify_state(
    key_kind: str,
    denial_case: str,
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user, _, _ = create_grant_backed_access_state(client, session_factory, customer="a")
    url, payload = key_metadata_create_request(str(user["id"]), key_kind=key_kind)
    permission = (
        permissions.AUTHORIZED_KEY_CREATE
        if key_kind == "inbound"
        else permissions.SERVICE_IDENTITY_KEY_CREATE
    )

    response = request(
        client,
        "POST",
        url,
        json=payload,
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permission,
            requested_scope="/sftp/customer-a/inbound",
        ),
    )

    assert response.status_code in {401, 403}
    assert key_metadata_counts(session_factory) == (0, 0)


@pytest.mark.parametrize("key_kind", ["inbound", "service"])
@pytest.mark.parametrize(
    "denial_case",
    [
        "missing_principal",
        "unknown_principal",
        "inactive_principal",
        "end_user",
        "missing_permission",
        "scope_mismatch",
        "revoked_assignment",
        "inactive_role",
    ],
)
def test_key_metadata_update_denial_does_not_modify_state(
    key_kind: str,
    denial_case: str,
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user, _, _ = create_grant_backed_access_state(client, session_factory, customer="a")
    url, payload = key_metadata_create_request(str(user["id"]), key_kind=key_kind)
    writer_headers = create_key_metadata_admin_headers(
        session_factory,
        username=f"{key_kind}-update-setup-admin",
        scope="/sftp/customer-a",
    )
    key = request(client, "POST", url, json=payload, headers=writer_headers).json()
    permission = (
        permissions.AUTHORIZED_KEY_UPDATE
        if key_kind == "inbound"
        else permissions.SERVICE_IDENTITY_KEY_UPDATE
    )

    response = request(
        client,
        "PATCH",
        f"{url}/{key['id']}",
        json={"enabled": False},
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permission,
            requested_scope="/sftp/customer-a/inbound",
        ),
    )

    assert response.status_code in {401, 403}
    with session_factory() as session:
        if key_kind == "inbound":
            persisted_key = session.get(InboundAuthorizedKey, key["id"])
        else:
            persisted_key = session.get(ServiceAccountIdentityKey, key["id"])
        assert persisted_key is not None
        assert persisted_key.enabled is True


def test_api_manages_inbound_authorized_keys_without_linux_calls(
    session_factory: sessionmaker[Session],
) -> None:
    inventory_executor = FakeInventoryExecutor()
    client = TestClient(
        create_app(session_factory=session_factory, managed_root="/sftp", inventory_executor=inventory_executor)
    )
    user = request(
        client,
        "POST",
        "/users",
        json={"username": "alice"},
        headers=create_principal_with_admin_permission(
            session_factory,
            username="inbound-key-user-admin",
            permission=permissions.PRINCIPAL_CREATE,
            scope="/sftp",
        ),
    ).json()
    key_headers = create_key_metadata_admin_headers(
        session_factory,
        username="inbound-key-admin",
    )

    create_response = request(
        client,
        "POST",
        f"/users/{user['id']}/authorized-keys",
        json={
            "public_key": PUBLIC_KEY,
            "fingerprint": "SHA256:client",
            "label": "Alice laptop",
            "enabled": True,
        },
        headers=key_headers,
    )

    assert create_response.status_code == 201
    created = create_response.json()
    assert created["user_id"] == user["id"]
    assert created["public_key"] == PUBLIC_KEY
    assert created["fingerprint"] == "SHA256:client"
    assert created["label"] == "Alice laptop"
    assert created["enabled"] is True
    assert "private_key" not in created
    assert "private_key_reference" not in created

    listed = request(client, "GET", f"/users/{user['id']}/authorized-keys", headers=key_headers).json()
    fetched = request(client, "GET", f"/users/{user['id']}/authorized-keys/{created['id']}", headers=key_headers).json()
    assert [key["id"] for key in listed] == [created["id"]]
    assert fetched["id"] == created["id"]
    assert fetched["public_key"] == created["public_key"]

    disabled = request(
        client,
        "PATCH",
        f"/users/{user['id']}/authorized-keys/{created['id']}",
        json={"enabled": False},
        headers=key_headers,
    ).json()
    assert disabled["enabled"] is False
    assert request(
        client,
        "GET",
        f"/users/{user['id']}/authorized-keys/{created['id']}",
        headers=key_headers,
    ).json()["enabled"] is False
    assert inventory_executor.commands == []


def test_api_manages_service_identity_keys_without_exposing_private_material(
    session_factory: sessionmaker[Session],
) -> None:
    inventory_executor = FakeInventoryExecutor()
    client = TestClient(
        create_app(session_factory=session_factory, managed_root="/sftp", inventory_executor=inventory_executor)
    )
    user = request(
        client,
        "POST",
        "/users",
        json={"username": "svc_sftp"},
        headers=create_principal_with_admin_permission(
            session_factory,
            username="service-key-user-admin",
            permission=permissions.PRINCIPAL_CREATE,
            scope="/sftp",
        ),
    ).json()
    key_headers = create_key_metadata_admin_headers(
        session_factory,
        username="service-key-admin",
    )

    create_response = request(
        client,
        "POST",
        f"/users/{user['id']}/service-identity-keys",
        json={
            "public_key": PUBLIC_KEY,
            "private_key_reference": "secret://sftp/svc_sftp/identity",
            "fingerprint": "SHA256:service",
            "label": "Service identity",
            "algorithm": "ssh-ed25519",
        },
        headers=key_headers,
    )

    assert create_response.status_code == 201
    created = create_response.json()
    assert created["user_id"] == user["id"]
    assert created["public_key"] == PUBLIC_KEY
    assert created["private_key_reference"] == "secret://sftp/svc_sftp/identity"
    assert created["fingerprint"] == "SHA256:service"
    assert created["algorithm"] == "ssh-ed25519"
    assert "private_key" not in created
    assert "private_key_material" not in created

    listed = request(client, "GET", f"/users/{user['id']}/service-identity-keys", headers=key_headers).json()
    fetched = request(
        client,
        "GET",
        f"/users/{user['id']}/service-identity-keys/{created['id']}",
        headers=key_headers,
    ).json()
    assert [key["id"] for key in listed] == [created["id"]]
    assert fetched["id"] == created["id"]
    assert fetched["public_key"] == created["public_key"]

    disabled = request(
        client,
        "PATCH",
        f"/users/{user['id']}/service-identity-keys/{created['id']}",
        json={"enabled": False},
        headers=key_headers,
    ).json()
    assert disabled["enabled"] is False
    assert inventory_executor.commands == []


def test_api_key_duplicate_and_invalid_errors(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user = request(
        client,
        "POST",
        "/users",
        json={"username": "alice"},
        headers=create_principal_with_admin_permission(
            session_factory,
            username="key-error-user-admin",
            permission=permissions.PRINCIPAL_CREATE,
            scope="/sftp",
        ),
    ).json()
    payload = {"public_key": PUBLIC_KEY, "fingerprint": "SHA256:client"}
    key_headers = create_key_metadata_admin_headers(
        session_factory,
        username="key-error-admin",
    )

    assert request(
        client,
        "POST",
        f"/users/{user['id']}/authorized-keys",
        json=payload,
        headers=key_headers,
    ).status_code == 201

    duplicate = request(client, "POST", f"/users/{user['id']}/authorized-keys", json=payload, headers=key_headers)
    invalid = request(
        client,
        "POST",
        f"/users/{user['id']}/service-identity-keys",
        json={
            "public_key": "not-a-key",
            "private_key_reference": "secret://sftp/alice/identity",
            "fingerprint": "SHA256:service",
        },
        headers=key_headers,
    )

    assert duplicate.status_code == 409
    assert invalid.status_code == 422
    assert "Traceback" not in duplicate.text
    assert "Traceback" not in invalid.text


def test_api_key_routes_write_audit_events(session_factory: sessionmaker[Session]) -> None:
    client = TestClient(create_app(session_factory=session_factory, managed_root="/sftp"))
    user = request(
        client,
        "POST",
        "/users",
        json={"username": "alice"},
        headers=create_principal_with_admin_permission(
            session_factory,
            username="key-audit-user-admin",
            permission=permissions.PRINCIPAL_CREATE,
            scope="/sftp",
        ),
    ).json()
    key_headers = create_key_metadata_admin_headers(
        session_factory,
        username="key-auditor",
    )
    created = request(
        client,
        "POST",
        f"/users/{user['id']}/authorized-keys?actor=admin",
        json={"public_key": SECOND_PUBLIC_KEY, "fingerprint": "SHA256:client2"},
        headers=key_headers,
    ).json()
    request(
        client,
        "PATCH",
        f"/users/{user['id']}/authorized-keys/{created['id']}?actor=admin",
        json={"enabled": False},
        headers=key_headers,
    )

    with session_factory() as session:
        events = AuditEventRepository(session).list()

    key_events = [event for event in events if event.target_id == created["id"]]
    assert [event.action for event in key_events] == ["ssh_key_created", "ssh_key_disabled"]
    assert [event.actor for event in key_events] == ["key-auditor", "key-auditor"]


def test_audit_events_require_full_managed_root_audit_permission(
    monkeypatch: pytest.MonkeyPatch,
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    def forbidden_list_events(*args: object, **kwargs: object) -> object:
        raise AssertionError("denied audit read must not retrieve audit events")

    monkeypatch.setattr("sftp_access_manager.audit.event_store.AuditEventStore.list_events", forbidden_list_events)
    headers = create_principal_with_admin_permission(
        session_factory,
        username="customer-a-auditor",
        permission=permissions.AUDIT_READ,
        scope="/sftp/customer-a",
    )

    response = request(client, "GET", "/audit-events", headers=headers)

    assert response.status_code == 403


def test_inventory_api_default_executor_is_non_executing(session_factory: sessionmaker[Session]) -> None:
    client = TestClient(create_app(session_factory=session_factory, managed_root="/sftp"))

    response = request(
        client,
        "GET",
        "/inventory/users",
        headers=create_principal_with_admin_permission(
            session_factory,
            username="default-inventory-reader",
            permission=permissions.INVENTORY_READ,
            scope="/sftp",
        ),
    )

    assert response.status_code == 503
    assert response.json() == {"detail": "inventory command did not execute; executor is in dry-run mode"}


@pytest.mark.parametrize(
    "settings",
    [
        Settings(enable_real_inventory=True, real_execution_enabled=False),
        Settings(enable_real_inventory=False, real_execution_enabled=True),
    ],
)
def test_inventory_api_requires_both_real_inventory_flags(
    session_factory: sessionmaker[Session],
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_run(*args: object, **kwargs: object) -> object:
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(executor.subprocess, "run", fail_run)
    client = TestClient(
        create_app(
            session_factory=session_factory,
            managed_root="/sftp",
            settings=settings,
        )
    )

    response = request(
        client,
        "GET",
        "/inventory/users",
        headers=create_principal_with_admin_permission(
            session_factory,
            username=f"inventory-flags-reader-{settings.enable_real_inventory}",
            permission=permissions.INVENTORY_READ,
            scope="/sftp",
        ),
    )

    assert response.status_code == 503
    assert response.json() == {"detail": "inventory command did not execute; executor is in dry-run mode"}


def test_inventory_api_can_use_explicit_real_read_only_inventory(
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        assert args == ["getent", "passwd"]
        assert shell is False
        return subprocess.CompletedProcess(
            args=args,
            returncode=0,
            stdout="alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            stderr="",
        )

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    client = TestClient(
        create_app(
            session_factory=session_factory,
            managed_root="/sftp",
            settings=Settings(enable_real_inventory=True, real_execution_enabled=True),
        )
    )

    response = request(
        client,
        "GET",
        "/inventory/users",
        headers=create_principal_with_admin_permission(
            session_factory,
            username="real-inventory-reader",
            permission=permissions.INVENTORY_READ,
            scope="/sftp",
        ),
    )

    assert response.status_code == 200
    assert response.json()[0]["username"] == "alice"


def test_drift_report_api_compares_desired_state_with_mocked_inventory(
    drift_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username="drift-access-state-admin",
    )
    user = request(drift_client, "POST", "/users", json={"username": "alice"}, headers=access_state_headers).json()
    role = request(
        drift_client,
        "POST",
        "/roles",
        json={"name": "customer_a_upload", "linux_group": "sftp_customer_a_upload"},
        headers=access_state_headers,
    ).json()
    request(drift_client, "POST", f"/users/{user['id']}/roles/{role['id']}", headers=access_state_headers)
    desired_state_headers = create_desired_state_admin_headers(
        session_factory,
        username="drift-desired-state-admin",
    )
    folder = request(
        drift_client,
        "POST",
        "/folders",
        json={
            "path": "/sftp/customer-a/inbound",
            "owner": "alice",
            "group": "sftp_customer_a_upload",
            "mode": 0o770,
        },
        headers=desired_state_headers,
    ).json()
    grant = request(
        drift_client,
        "POST",
        "/permission-grants",
        json={"role_id": role["id"], "folder_id": folder["id"], "permission": "write"},
        headers=desired_state_headers,
    ).json()

    response = request(
        drift_client,
        "GET",
        "/drift-report",
        headers=create_principal_with_admin_permission(
            session_factory,
            username="drift-reader",
            permission=permissions.DRIFT_READ,
            scope="/sftp",
        ),
    )

    assert response.status_code == 200
    report = response.json()
    assert report["has_drift"] is True
    assert [item["resource_type"] for item in report["items"]] == [
        "group_membership",
        "acl",
        "default_acl",
        "selinux_context",
    ]
    assert report["items"][0]["desired_state"] == {
        "username": "alice",
        "group": "sftp_customer_a_upload",
    }
    assert report["items"][1]["resource_id"] == grant["id"]
    assert report["items"][1]["suggested_planned_action"]["kind"] == "set_acl"
    assert report["items"][2]["resource_id"] == grant["id"]
    assert report["items"][2]["suggested_planned_action"]["kind"] == "set_default_acl"
    assert report["items"][3]["desired_state"] == {
        "path": "/sftp/customer-a/inbound",
        "context": "system_u:object_r:ssh_home_t:s0",
    }


@pytest.mark.parametrize("denial_case", ["missing_permission", "scope_mismatch"])
def test_drift_report_denial_occurs_before_inventory_access(
    denial_case: str,
    session_factory: sessionmaker[Session],
) -> None:
    inventory_executor = DriftApiFakeInventoryExecutor()
    client = TestClient(
        create_app(session_factory=session_factory, managed_root="/sftp", inventory_executor=inventory_executor)
    )

    response = request(
        client,
        "GET",
        "/drift-report",
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.DRIFT_READ,
        ),
    )

    assert response.status_code == 403
    assert "has_drift" not in response.text
    assert inventory_executor.commands == []


def test_drift_report_api_default_executor_is_non_executing(session_factory: sessionmaker[Session]) -> None:
    client = TestClient(create_app(session_factory=session_factory, managed_root="/sftp"))

    response = request(
        client,
        "GET",
        "/drift-report",
        headers=create_principal_with_admin_permission(
            session_factory,
            username="default-drift-reader",
            permission=permissions.DRIFT_READ,
            scope="/sftp",
        ),
    )

    assert response.status_code == 503
    assert response.json() == {"detail": "inventory command did not execute; executor is in dry-run mode"}


@pytest.mark.parametrize("denial_case", ["missing_principal", "missing_permission", "scope_mismatch"])
def test_reconcile_plan_denial_does_not_generate_plan_or_persist_state(
    denial_case: str,
    reconcile_client: TestClient,
    reconcile_executor: ReconcileApiFakeInventoryExecutor,
    session_factory: sessionmaker[Session],
) -> None:
    if denial_case == "missing_principal":
        headers = None
    else:
        headers = create_principal_with_admin_permission(
            session_factory,
            username=f"{denial_case}-reconcile-reader",
            permission=permissions.JOB_CREATE
            if denial_case == "missing_permission"
            else permissions.RECONCILE_PLAN_READ,
            scope="/sftp" if denial_case == "missing_permission" else "/sftp/customer-b",
        )

    response = request(reconcile_client, "GET", "/reconcile/plan", headers=headers)

    assert response.status_code in {401, 403}
    assert reconcile_executor.commands == []
    assert persisted_job_and_action_counts(session_factory) == (0, 0)


def test_user_workflow_reconcile_job_creates_pending_job_actions_and_audit_event(
    workflow_reconcile_client: TestClient,
    workflow_reconcile_executor: WorkflowReconcileApiFakeInventoryExecutor,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_workflow_reconcile_user(session_factory)
    headers = create_principal_with_admin_permissions(
        session_factory,
        username="workflow-reconcile-operator",
        granted_permissions=(
            permissions.PRINCIPAL_READ,
            permissions.RECONCILE_PLAN_READ,
            permissions.JOB_CREATE,
        ),
        scope="/sftp",
    )

    response = request(
        workflow_reconcile_client,
        "POST",
        f"/users/{user_id}/workflow/reconcile-job",
        headers=headers,
    )

    assert response.status_code == 201
    body = response.json()
    assert body["job_status"] == "pending"
    assert body["action_count"] == 1
    assert body["action_types"] == ["create_user"]
    assert body["approval_required"] is True
    assert body["job_route"] == f"/jobs/{body['job_id']}"
    assert all(command[0] in {"getent", "stat", "getfacl"} for command in workflow_reconcile_executor.commands)
    assert all(command[0] not in {"useradd", "mkdir", "setfacl", "usermod"} for command in workflow_reconcile_executor.commands)

    with session_factory() as session:
        job = JobRepository(session).get(body["job_id"])
        assert job is not None
        assert job.kind == "reconcile"
        assert job.status == "pending"
        assert job.dry_run is False  # Eligible only after a separate approval.
        assert job.result == {}
        assert job.logs == []
        assert job.payload == {
            "managed_root": "/sftp",
            "user_id": user_id,
            "username": "alice",
            "workflow": "user_reconcile",
        }
        actions = JobActionRepository(session).list_for_job(job.id)
        assert len(actions) == 1
        action = actions[0]
        assert action.action_kind == "create_user"
        assert action.canonical_action_kind == "create_user"
        assert action.resource_type == "user"
        assert action.resource_scope == "/sftp/alice"
        assert action.resource_id == "alice"
        assert action.managed_root == "/sftp"
        assert action.approval_required is True
        assert action.approved is False
        assert action.apply_status == "pending"
        assert action.execution_attempts == 0
        assert action.applied_by is None
        audit_events = AuditEventRepository(session).list()
        assert [event.action for event in audit_events] == [
            "job_created",
            "workflow_reconcile_job_created",
        ]
        assert audit_events[0].actor == "workflow-reconcile-operator"
        assert audit_events[1].metadata_json == {
            "username": "alice",
            "job_id": job.id,
            "action_count": 1,
            "action_types": ["create_user"],
        }


def test_bulk_workflow_reconcile_job_creates_one_pending_job_with_aggregated_actions_and_audit(
    monkeypatch: pytest.MonkeyPatch,
    workflow_reconcile_client: TestClient,
    workflow_reconcile_executor: WorkflowReconcileApiFakeInventoryExecutor,
    session_factory: sessionmaker[Session],
) -> None:
    def forbidden_primitive(*args: object, **kwargs: object) -> object:
        raise AssertionError("bulk workflow planning must not execute Linux primitives")

    monkeypatch.setattr("sftp_access_manager.core.apply.ensure_user", forbidden_primitive)
    alice_id, bob_id = create_bulk_workflow_reconcile_users(session_factory)
    headers = create_principal_with_admin_permissions(
        session_factory,
        username="bulk-workflow-operator",
        granted_permissions=(
            permissions.PRINCIPAL_READ,
            permissions.RECONCILE_PLAN_READ,
            permissions.JOB_CREATE,
        ),
        scope="/sftp",
    )

    response = request(
        workflow_reconcile_client,
        "POST",
        "/users/workflows/reconcile-job",
        json={"user_ids": [alice_id, bob_id], "reason": "bulk ticket"},
        headers=headers,
    )

    assert response.status_code == 201
    body = response.json()
    assert body["job_status"] == "pending"
    assert body["user_count"] == 2
    assert body["action_count"] == 2
    assert body["action_types"] == ["create_user", "create_user"]
    assert body["approval_required"] is True
    assert body["job_route"] == f"/jobs/{body['job_id']}"
    assert all(command[0] in {"getent", "stat", "getfacl"} for command in workflow_reconcile_executor.commands)
    assert all(command[0] not in {"useradd", "mkdir", "setfacl", "usermod"} for command in workflow_reconcile_executor.commands)

    with session_factory() as session:
        job = JobRepository(session).get(body["job_id"])
        assert job is not None
        assert job.kind == "reconcile"
        assert job.status == "pending"
        assert job.dry_run is False  # Eligible only after a separate approval.
        assert job.payload == {
            "managed_root": "/sftp",
            "user_ids": [alice_id, bob_id],
            "usernames": ["alice", "bob"],
            "workflow": "bulk_user_reconcile",
            "reason": "bulk ticket",
        }
        actions = JobActionRepository(session).list_for_job(job.id)
        assert len(actions) == 2
        assert [action.canonical_action_kind for action in actions] == ["create_user", "create_user"]
        assert sorted(action.resource_scope for action in actions) == ["/sftp/alice", "/sftp/bob"]
        assert sorted(action.resource_id for action in actions) == ["alice", "bob"]
        assert all(action.approval_required for action in actions)
        assert all(action.approved is False for action in actions)
        assert all(action.apply_status == "pending" for action in actions)
        assert all(action.execution_attempts == 0 for action in actions)
        assert all(action.applied_by is None for action in actions)
        audit_events = AuditEventRepository(session).list()
        assert [event.action for event in audit_events] == [
            "job_created",
            "workflow_bulk_reconcile_job_created",
        ]
        assert audit_events[1].actor == "bulk-workflow-operator"
        assert audit_events[1].target_type == "job"
        assert audit_events[1].target_id == job.id
        assert audit_events[1].metadata_json == {
            "job_id": job.id,
            "selected_user_count": 2,
            "user_ids": [alice_id, bob_id],
            "usernames": ["alice", "bob"],
            "action_count": 2,
            "action_types": ["create_user", "create_user"],
            "reason": "bulk ticket",
        }

    history_response = request(
        workflow_reconcile_client,
        "GET",
        f"/users/{alice_id}/workflow-events?event_type=workflow_bulk_reconcile_job_created",
        headers=headers,
    )

    assert history_response.status_code == 200
    assert history_response.json()["event_count"] == 1
    assert history_response.json()["events"][0]["job_id"] == body["job_id"]


@pytest.mark.parametrize(
    "denial_case",
    [
        "missing_principal_read",
        "missing_reconcile_plan_read",
        "missing_job_create",
        "end_user",
        "revoked_assignment",
        "inactive_principal",
    ],
)
def test_bulk_workflow_reconcile_job_denial_does_not_inventory_or_persist(
    denial_case: str,
    workflow_reconcile_client: TestClient,
    workflow_reconcile_executor: WorkflowReconcileApiFakeInventoryExecutor,
    session_factory: sessionmaker[Session],
) -> None:
    alice_id, bob_id = create_bulk_workflow_reconcile_users(session_factory)

    response = request(
        workflow_reconcile_client,
        "POST",
        "/users/workflows/reconcile-job",
        json={"user_ids": [alice_id, bob_id]},
        headers=workflow_reconcile_denial_headers(session_factory, denial_case=denial_case),
    )

    assert response.status_code == 403
    assert workflow_reconcile_executor.commands == []
    assert persisted_job_and_action_counts(session_factory) == (0, 0)


def test_bulk_workflow_reconcile_job_rejects_unauthorized_selected_user_without_state(
    workflow_reconcile_client: TestClient,
    workflow_reconcile_executor: WorkflowReconcileApiFakeInventoryExecutor,
    session_factory: sessionmaker[Session],
) -> None:
    alice_id, bob_id = create_bulk_workflow_reconcile_users(session_factory)
    headers = create_principal_with_admin_permissions(
        session_factory,
        username="bulk-workflow-alice-only",
        granted_permissions=(
            permissions.PRINCIPAL_READ,
            permissions.RECONCILE_PLAN_READ,
            permissions.JOB_CREATE,
        ),
        scope="/sftp/alice",
    )

    response = request(
        workflow_reconcile_client,
        "POST",
        "/users/workflows/reconcile-job",
        json={"user_ids": [alice_id, bob_id]},
        headers=headers,
    )

    assert response.status_code == 403
    assert workflow_reconcile_executor.commands == []
    assert persisted_job_and_action_counts(session_factory) == (0, 0)


def test_user_workflow_events_include_workflow_job_creation(
    workflow_reconcile_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_workflow_reconcile_user(session_factory)
    workflow_headers = create_principal_with_admin_permissions(
        session_factory,
        username="workflow-history-creator",
        granted_permissions=(
            permissions.PRINCIPAL_READ,
            permissions.RECONCILE_PLAN_READ,
            permissions.JOB_CREATE,
        ),
        scope="/sftp",
    )
    job_response = request(
        workflow_reconcile_client,
        "POST",
        f"/users/{user_id}/workflow/reconcile-job",
        headers=workflow_headers,
    )
    read_headers = create_principal_with_admin_permission(
        session_factory,
        username="workflow-history-reader",
        permission=permissions.PRINCIPAL_READ,
        scope="/sftp",
    )

    response = request(
        workflow_reconcile_client,
        "GET",
        f"/users/{user_id}/workflow-events",
        headers=read_headers,
    )

    assert job_response.status_code == 201
    assert response.status_code == 200
    body = response.json()
    assert body["user_id"] == user_id
    assert body["username"] == "alice"
    assert body["event_count"] == 1
    assert body["latest_event"] == body["events"][0]["timestamp"]
    event = body["events"][0]
    assert event["event_type"] == "workflow_reconcile_job_created"
    assert event["actor"] == "workflow-history-creator"
    assert event["job_id"] == job_response.json()["job_id"]
    assert event["action_id"] is None
    assert event["status"] == "created"
    assert event["source"] == "audit"
    assert event["details"]["metadata"]["action_types"] == ["create_user"]


def test_user_workflow_events_include_approval_and_reapproval_events(
    workflow_reconcile_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_workflow_reconcile_user(session_factory)
    workflow_headers = create_principal_with_admin_permissions(
        session_factory,
        username="workflow-approval-creator",
        granted_permissions=(
            permissions.PRINCIPAL_READ,
            permissions.RECONCILE_PLAN_READ,
            permissions.JOB_CREATE,
        ),
        scope="/sftp",
    )
    job = request(
        workflow_reconcile_client,
        "POST",
        f"/users/{user_id}/workflow/reconcile-job",
        headers=workflow_headers,
    ).json()
    actions = request(
        workflow_reconcile_client,
        "GET",
        f"/jobs/{job['job_id']}/actions",
        headers=create_principal_with_admin_permission(
            session_factory,
            username="workflow-approval-action-reader",
            permission=permissions.JOB_READ,
            scope="/sftp",
        ),
    ).json()["actions"]
    action_id = actions[0]["id"]
    approval_headers = create_principal_with_admin_permissions(
        session_factory,
        username="workflow-approver",
        granted_permissions=(permissions.JOB_APPROVE, permissions.JOB_REAPPROVE),
        scope="/sftp",
    )

    approve_response = request(
        workflow_reconcile_client,
        "POST",
        f"/jobs/{job['job_id']}/actions/{action_id}/approve",
        json={"actor": "ignored", "reason": "ticket-approval"},
        headers=approval_headers,
    )
    reapprove_response = request(
        workflow_reconcile_client,
        "POST",
        f"/jobs/{job['job_id']}/actions/{action_id}/reapprove",
        json={"actor": "ignored", "reason": "ticket-reapproval"},
        headers=approval_headers,
    )
    response = request(
        workflow_reconcile_client,
        "GET",
        f"/users/{user_id}/workflow-events",
        headers=create_principal_with_admin_permission(
            session_factory,
            username="workflow-approval-history-reader",
            permission=permissions.PRINCIPAL_READ,
            scope="/sftp",
        ),
    )

    assert approve_response.status_code == 200
    assert reapprove_response.status_code == 200
    assert response.status_code == 200
    events = response.json()["events"]
    event_types = [event["event_type"] for event in events]
    assert event_types[:2] == ["job_action_reapproved", "job_action_approved"]
    assert {event["job_id"] for event in events[:2]} == {job["job_id"]}
    assert {event["action_id"] for event in events[:2]} == {action_id}
    assert events[0]["details"]["details"] == {"reason": "ticket-reapproval"}
    assert events[1]["details"]["details"] == {"reason": "ticket-approval"}


def test_user_workflow_events_include_worker_action_outcomes_and_filters(
    workflow_reconcile_client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_workflow_reconcile_user(session_factory)
    workflow_headers = create_principal_with_admin_permissions(
        session_factory,
        username="workflow-worker-creator",
        granted_permissions=(
            permissions.PRINCIPAL_READ,
            permissions.RECONCILE_PLAN_READ,
            permissions.JOB_CREATE,
        ),
        scope="/sftp",
    )
    job = request(
        workflow_reconcile_client,
        "POST",
        f"/users/{user_id}/workflow/reconcile-job",
        headers=workflow_headers,
    ).json()
    with session_factory() as session:
        action = JobActionRepository(session).list_for_job(job["job_id"])[0]
        audit = AuditEventRepository(session)
        audit.create(
            actor="worker",
            action="apply_action_applied",
            target_type="planned_action",
            target_id=action.planned_action_hash,
            result="applied",
            message="Apply action applied: create_user",
            metadata={"action_hash": action.planned_action_hash, "action_kind": action.canonical_action_kind},
        )
        audit.create(
            actor="worker",
            action="apply_action_failed",
            target_type="planned_action",
            target_id=action.planned_action_hash,
            result="failed",
            message="Apply action failed: create_user",
            metadata={"action_hash": action.planned_action_hash, "action_kind": action.canonical_action_kind},
            details={"error": "example failure"},
        )
        session.commit()
    headers = create_principal_with_admin_permission(
        session_factory,
        username="workflow-worker-history-reader",
        permission=permissions.PRINCIPAL_READ,
        scope="/sftp",
    )

    all_events = request(
        workflow_reconcile_client,
        "GET",
        f"/users/{user_id}/workflow-events",
        headers=headers,
    )
    failed_events = request(
        workflow_reconcile_client,
        "GET",
        f"/users/{user_id}/workflow-events?event_type=worker_action_failed",
        headers=headers,
    )
    job_events = request(
        workflow_reconcile_client,
        "GET",
        f"/users/{user_id}/workflow-events?job_id={job['job_id']}",
        headers=headers,
    )

    assert all_events.status_code == 200
    assert failed_events.status_code == 200
    assert job_events.status_code == 200
    event_types = {event["event_type"] for event in all_events.json()["events"]}
    assert {"worker_action_applied", "worker_action_failed"}.issubset(event_types)
    assert [event["event_type"] for event in failed_events.json()["events"]] == ["worker_action_failed"]
    assert failed_events.json()["events"][0]["details"]["details"] == {"error": "example failure"}
    assert job_events.json()["event_count"] == 3
    assert {event["job_id"] for event in job_events.json()["events"]} == {job["job_id"]}


@pytest.mark.parametrize(
    "denial_case",
    ["missing_permission", "scope_mismatch", "end_user", "revoked_assignment", "inactive_principal"],
)
def test_user_workflow_events_denied_for_unauthorized_principals(
    denial_case: str,
    workflow_reconcile_client: TestClient,
    workflow_reconcile_executor: WorkflowReconcileApiFakeInventoryExecutor,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_workflow_reconcile_user(session_factory)

    response = request(
        workflow_reconcile_client,
        "GET",
        f"/users/{user_id}/workflow-events",
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.PRINCIPAL_READ,
        ),
    )

    assert response.status_code == 403
    assert workflow_reconcile_executor.commands == []


@pytest.mark.parametrize(
    "denial_case",
    [
        "missing_principal_read",
        "missing_reconcile_plan_read",
        "missing_job_create",
        "end_user",
        "revoked_assignment",
        "inactive_principal",
    ],
)
def test_user_workflow_reconcile_job_denial_does_not_inventory_or_persist(
    denial_case: str,
    workflow_reconcile_client: TestClient,
    workflow_reconcile_executor: WorkflowReconcileApiFakeInventoryExecutor,
    session_factory: sessionmaker[Session],
) -> None:
    user_id = create_workflow_reconcile_user(session_factory)

    response = request(
        workflow_reconcile_client,
        "POST",
        f"/users/{user_id}/workflow/reconcile-job",
        headers=workflow_reconcile_denial_headers(session_factory, denial_case=denial_case),
    )

    assert response.status_code == 403
    assert workflow_reconcile_executor.commands == []
    assert persisted_job_and_action_counts(session_factory) == (0, 0)


def test_reconcile_plan_endpoint_returns_plan_only_without_applying_changes(
    reconcile_client: TestClient,
    reconcile_executor: ReconcileApiFakeInventoryExecutor,
    session_factory: sessionmaker[Session],
) -> None:
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username="reconcile-access-state-admin",
    )
    user = request(reconcile_client, "POST", "/users", json={"username": "alice"}, headers=access_state_headers).json()
    role = request(
        reconcile_client,
        "POST",
        "/roles",
        json={"name": "customer_a_upload", "linux_group": "sftp_customer_a_upload"},
        headers=access_state_headers,
    ).json()
    request(reconcile_client, "POST", f"/users/{user['id']}/roles/{role['id']}", headers=access_state_headers)
    desired_state_headers = create_desired_state_admin_headers(
        session_factory,
        username="reconcile-desired-state-admin",
    )
    folder = request(
        reconcile_client,
        "POST",
        "/folders",
        json={
            "path": "/sftp/customer-a/inbound",
            "owner": "alice",
            "group": "sftp_customer_a_upload",
            "mode": 0o770,
        },
        headers=desired_state_headers,
    ).json()
    request(
        reconcile_client,
        "POST",
        "/permission-grants",
        json={"role_id": role["id"], "folder_id": folder["id"], "permission": "write"},
        headers=desired_state_headers,
    )

    response = request(
        reconcile_client,
        "GET",
        "/reconcile/plan",
        headers=create_principal_with_admin_permission(
            session_factory,
            username="reconcile-reader",
            permission=permissions.RECONCILE_PLAN_READ,
            scope="/sftp",
        ),
    )

    assert response.status_code == 200
    assert response.json() == {
        "dry_run": True,
        "actions": [
            {
                "kind": "remove_user_from_group",
                "description": "Remove user bob from group sftp_customer_a_upload",
                "parameters": {
                    "username": "bob", "group": "sftp_customer_a_upload",
                    "resource_id": "bob:sftp_customer_a_upload",
                    "resource_scope": "/sftp/customer-a/inbound",
                    "review_scopes": ["/sftp/customer-a/inbound"],
                },
                "destructive": True,
                "requires_approval": True,
            }
        ],
    }
    assert all(command[0] in {"getent", "stat", "getfacl"} for command in reconcile_executor.commands)


def test_reconcile_plan_includes_authorized_keys_structured_action_without_linux_mutation(
    reconcile_client: TestClient,
    reconcile_executor: ReconcileApiFakeInventoryExecutor,
    session_factory: sessionmaker[Session],
) -> None:
    user = request(
        reconcile_client,
        "POST",
        "/users",
        json={"username": "alice"},
        headers=create_principal_with_admin_permission(
            session_factory,
            username="authorized-keys-reconcile-user-admin",
            permission=permissions.PRINCIPAL_CREATE,
            scope="/sftp",
        ),
    ).json()
    request(
        reconcile_client,
        "POST",
        f"/users/{user['id']}/authorized-keys",
        json={"public_key": PUBLIC_KEY, "fingerprint": "SHA256:client", "label": "Alice laptop"},
        headers=create_principal_with_admin_permission(
            session_factory,
            username="authorized-keys-reconcile-metadata-admin",
            permission=permissions.AUTHORIZED_KEY_CREATE,
            scope="/sftp",
        ),
    )

    response = request(
        reconcile_client,
        "GET",
        "/reconcile/plan",
        headers=create_principal_with_admin_permission(
            session_factory,
            username="authorized-keys-reconcile-reader",
            permission=permissions.RECONCILE_PLAN_READ,
            scope="/sftp",
        ),
    )

    assert response.status_code == 200
    actions = response.json()["actions"]
    assert actions == [
        {
            "kind": "sync_authorized_keys",
            "description": "Sync authorized_keys for alice",
            "parameters": {
                "resource_type": "authorized_keys",
                "action": "sync_authorized_keys",
                "target_user": "alice",
                "target_path": "managed-account://alice/authorized_keys",
                "desired_keys": [
                    {"public_key": PUBLIC_KEY, "fingerprint": "SHA256:client", "label": "Alice laptop"}
                ],
            },
            "destructive": False,
            "requires_approval": False,
        }
    ]
    assert "private_key" not in str(actions)
    assert "private_key_reference" not in str(actions)
    assert all(command[0] in {"getent", "stat"} for command in reconcile_executor.commands)


def test_unscoped_user_role_and_membership_use_configured_managed_root(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    headers = create_access_state_admin_headers(
        session_factory,
        username="configured-root-access-state-admin",
    )

    user_response = request(client, "POST", "/users", json={"username": "alice"}, headers=headers)
    role_response = request(
        client,
        "POST",
        "/roles",
        json={"name": "customer_a_upload", "linux_group": "sftp_customer_a_upload"},
        headers=headers,
    )
    membership_response = request(
        client,
        "POST",
        f"/users/{user_response.json()['id']}/roles/{role_response.json()['id']}",
        headers=headers,
    )

    assert user_response.status_code == 201
    assert role_response.status_code == 201
    assert membership_response.status_code == 200
    assert membership_response.json()["roles"] == [
        {"id": role_response.json()["id"], "name": "customer_a_upload",
         "linux_group": "sftp_customer_a_upload", "can_remove": False}
    ]
    assert request(client, "GET", "/users", headers=headers).json() == [membership_response.json()]
    assert request(client, "GET", "/roles", headers=headers).json() == [{**role_response.json(), "member_count": 1}]
    assert access_state_counts(session_factory) == (1, 1, 1)


def test_user_and_access_role_lists_filter_to_all_represented_grant_scopes(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    customer_a_user, customer_a_role, _ = create_grant_backed_access_state(
        client,
        session_factory,
        customer="a",
    )
    customer_b_user, customer_b_role, _ = create_grant_backed_access_state(
        client,
        session_factory,
        customer="b",
    )
    headers = create_principal_with_admin_permissions(
        session_factory,
        username="customer-a-access-state-reader",
        granted_permissions=(permissions.PRINCIPAL_READ, permissions.ACCESS_ROLE_READ),
        scope="/sftp/customer-a",
    )

    users_response = request(client, "GET", "/users", headers=headers)
    roles_response = request(client, "GET", "/roles", headers=headers)
    allowed_user_response = request(client, "GET", f"/users/{customer_a_user['id']}", headers=headers)
    denied_user_response = request(client, "GET", f"/users/{customer_b_user['id']}", headers=headers)
    allowed_role_response = request(client, "GET", f"/roles/{customer_a_role['id']}", headers=headers)
    denied_role_response = request(client, "GET", f"/roles/{customer_b_role['id']}", headers=headers)

    expected = {**customer_a_user, "roles": [{
        "id": customer_a_role["id"], "name": customer_a_role["name"],
        "linux_group": customer_a_role["linux_group"], "can_remove": False,
    }]}
    assert users_response.json() == [expected]
    assert allowed_user_response.json() == expected
    assert roles_response.json() == [{**customer_a_role, "member_count": 1}]
    assert allowed_user_response.status_code == 200
    assert denied_user_response.status_code == 403
    assert allowed_role_response.status_code == 200
    assert denied_role_response.status_code == 403
    assert "user_b" not in users_response.text
    assert "customer_b_upload" not in roles_response.text


def test_user_and_access_role_reads_require_every_represented_grant_scope(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user, role, _ = create_grant_backed_access_state(
        client,
        session_factory,
        customer="a",
    )
    desired_state_headers = create_desired_state_admin_headers(
        session_factory,
        username="mixed-scope-desired-state-admin",
    )
    folder = request(
        client,
        "POST",
        "/folders",
        json={
            "path": "/sftp/customer-b/inbound",
            "owner": "user_a",
            "group": "sftp_customer_a_upload",
            "mode": 0o770,
        },
        headers=desired_state_headers,
    ).json()
    request(
        client,
        "POST",
        "/permission-grants",
        json={"role_id": role["id"], "folder_id": folder["id"], "permission": "write"},
        headers=desired_state_headers,
    )
    headers = create_principal_with_admin_permissions(
        session_factory,
        username="customer-a-only-access-state-reader",
        granted_permissions=(permissions.PRINCIPAL_READ, permissions.ACCESS_ROLE_READ),
        scope="/sftp/customer-a",
    )

    users_response = request(client, "GET", "/users", headers=headers)
    roles_response = request(client, "GET", "/roles", headers=headers)
    user_response = request(client, "GET", f"/users/{user['id']}", headers=headers)
    role_response = request(client, "GET", f"/roles/{role['id']}", headers=headers)

    assert users_response.json() == []
    assert roles_response.json() == []
    assert user_response.status_code == 403
    assert role_response.status_code == 403
    assert "user_a" not in users_response.text
    assert "customer_a_upload" not in roles_response.text


class MembershipHost:
    enable_real_execution = True

    def __init__(self) -> None:
        self.members = {"alice", "bob"}
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        if command == ("getent", "passwd", "alice"):
            output = "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin"
        elif command == ("getent", "initgroups", "alice"):
            return CommandResult(command, 1, "", "NSS unavailable", False)
        elif command == ("getent", "group", "upload"):
            output = "upload:x:2000:" + ",".join(sorted(self.members))
        elif command == ("id", "-nG", "alice"):
            output = "read upload" if "alice" in self.members else "read"
        elif command == ("gpasswd", "-d", "alice", "upload"):
            self.members.remove("alice")
            output = ""
        else:
            raise AssertionError(command)
        return CommandResult(command, 0, output, "", False)


@pytest.mark.parametrize("reassigned", [False, True])
def test_role_removal_preview_and_review(
    client: TestClient, session_factory: sessionmaker[Session], reassigned: bool,
) -> None:
    with session_factory() as session:
        upload = Role(name="upload", linux_group="upload")
        read = Role(name="read", linux_group="read")
        alice = User(username="alice", roles=[upload, read])
        bob = User(username="bob", roles=[upload])
        first = Folder(path="/sftp/customer-a/files", owner="root", group="upload", mode=0o750)
        second = Folder(path="/sftp/customer-b/files", owner="root", group="upload", mode=0o750)
        session.add_all([alice, bob, PermissionGrant(folder=first, role=upload, permission="write"),
                         PermissionGrant(folder=second, role=upload, permission="write"),
                         PermissionGrant(folder=second, role=read, permission="read")])
        session.commit()
        user_id, role_id, bob_id = alice.id, upload.id, bob.id
    path = f"/users/{user_id}/roles/{role_id}"
    rights = (permissions.PRINCIPAL_READ, permissions.EFFECTIVE_ACCESS_READ, permissions.JOB_CREATE,
              permissions.JOB_APPROVE, permissions.ACCESS_ROLE_READ, permissions.ACCESS_ROLE_ASSIGN_MEMBER,
              permissions.ACCESS_ROLE_REMOVE_MEMBER)
    admin = create_principal_with_admin_permissions(
        session_factory, username="manager", scope="/sftp", granted_permissions=rights)
    limited = create_principal_with_admin_permissions(
        session_factory, username="limited", scope="/sftp/customer-a", granted_permissions=rights)
    assign_only = create_principal_with_admin_permissions(
        session_factory, username="assigner", scope="/sftp", granted_permissions=rights[:-1])
    preview = request(client, "GET", path + "/removal-preview", headers=admin)
    assert preview.status_code == 200, preview.text
    assert preview.json()["changes"] == [
        {"path": "/sftp/customer-a/files", "before": "write", "after": None, "remaining_roles": []},
        {"path": "/sftp/customer-b/files", "before": "write", "after": "read", "remaining_roles": ["read"]},
    ]
    body = {"reason": "Team change", "preview_token": preview.json()["preview_token"]}
    for headers in (limited, assign_only):
        assert request(client, "GET", path + "/removal-preview", headers=headers).status_code == 403
        assert request(client, "DELETE", path, headers=headers, json=body).status_code == 403
    assert request(client, "DELETE", path, headers=admin, json={**body, "reason": " "}).status_code == 422
    assert request(client, "DELETE", path, headers=admin, json={**body, "preview_token": "0"*64}).status_code == 409
    response = request(client, "DELETE", path, headers=admin, json=body)
    assert response.status_code == 202, response.text
    assert request(client, "DELETE", path, headers=admin, json=body).status_code == 404
    job_id = response.json()["id"]
    with session_factory() as session:
        assert [r.name for r in session.get(User, user_id).roles] == ["read"]
        assert [r.name for r in session.get(User, bob_id).roles] == ["upload"]
        assert session.scalar(select(func.count()).select_from(PermissionGrant)) == 3
        action, = JobActionRepository(session).list_for_job(job_id)
        assert action.action_kind == "remove_user_from_group" and not action.approved
        event, = [e for e in AuditEventRepository(session).list() if e.action == "user_role_removed"]
        assert event.actor == "manager" and event.metadata_json["reason"] == "Team change"
        action_id = action.id
    approve = f"/jobs/{job_id}/actions/{action_id}/approve"
    assert request(client, "POST", approve, headers=limited, json={"reason": "Review"}).status_code == 403
    assert request(client, "POST", approve, headers=admin, json={"reason": "Review"}).status_code == 200
    if reassigned:
        assert request(client, "POST", path, headers=admin).status_code == 200
    host = MembershipHost()
    with session_factory() as session:
        summary = WorkerApplyService(session, executor=host, managed_roots=("/sftp",),
                                     real_execution_enabled=True).apply_job_action(action_id)
    if reassigned:
        assert summary.refused_count == 1 and not host.commands
    else:
        assert summary.applied_count == 1, summary
        assert host.members == {"bob"}
        assert host.commands.index(("gpasswd", "-d", "alice", "upload")) < max(
            i for i, cmd in enumerate(host.commands) if cmd == ("id", "-nG", "alice")
        )
        with session_factory() as session:
            reports = [e for e in AuditEventRepository(session).list() if e.action == "filesystem_access_verified"]
            assert len(reports) == 2
            assert all(e.result == "indeterminate" and e.metadata_json["job_id"] == job_id for e in reports)


def test_membership_assignment_allows_parent_scope_for_grant_backed_role(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user, role, _ = create_grant_backed_access_state(
        client,
        session_factory,
        customer="a",
        assign_member=False,
    )
    headers = create_principal_with_admin_permission(
        session_factory,
        username="customer-a-membership-admin",
        permission=permissions.ACCESS_ROLE_ASSIGN_MEMBER,
        scope="/sftp/customer-a",
    )

    response = request(client, "POST", f"/users/{user['id']}/roles/{role['id']}", headers=headers)

    assert response.status_code == 200
    assert access_state_counts(session_factory) == (1, 1, 1)


@pytest.mark.parametrize(
    "denial_case",
    [
        "missing_principal",
        "unknown_principal",
        "inactive_principal",
        "end_user",
        "missing_permission",
        "scope_mismatch",
        "revoked_assignment",
        "inactive_role",
    ],
)
def test_user_creation_denial_does_not_modify_access_state(
    denial_case: str,
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    response = request(
        client,
        "POST",
        "/users",
        json={"username": "alice"},
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.PRINCIPAL_CREATE,
        ),
    )

    assert response.status_code in {401, 403}
    assert access_state_counts(session_factory) == (0, 0, 0)


@pytest.mark.parametrize(
    "denial_case",
    [
        "missing_principal",
        "unknown_principal",
        "inactive_principal",
        "end_user",
        "missing_permission",
        "scope_mismatch",
        "revoked_assignment",
        "inactive_role",
    ],
)
def test_access_role_creation_denial_does_not_modify_access_state(
    denial_case: str,
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    response = request(
        client,
        "POST",
        "/roles",
        json={"name": "customer_a_upload", "linux_group": "sftp_customer_a_upload"},
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.ACCESS_ROLE_CREATE,
        ),
    )

    assert response.status_code in {401, 403}
    assert access_state_counts(session_factory) == (0, 0, 0)


@pytest.mark.parametrize(
    "denial_case",
    [
        "missing_principal",
        "unknown_principal",
        "inactive_principal",
        "end_user",
        "missing_permission",
        "scope_mismatch",
        "revoked_assignment",
        "inactive_role",
    ],
)
def test_membership_assignment_denial_does_not_modify_access_state(
    denial_case: str,
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    user, role, _ = create_grant_backed_access_state(
        client,
        session_factory,
        customer="a",
        assign_member=False,
    )

    response = request(
        client,
        "POST",
        f"/users/{user['id']}/roles/{role['id']}",
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.ACCESS_ROLE_ASSIGN_MEMBER,
            requested_scope="/sftp/customer-a/inbound",
        ),
    )

    assert response.status_code in {401, 403}
    assert access_state_counts(session_factory) == (1, 1, 0)


def test_api_rejects_invalid_usernames(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    response = request(
        client,
        "POST",
        "/users",
        json={"username": "Alice"},
        headers=create_principal_with_admin_permission(
            session_factory,
            username="invalid-username-admin",
            permission=permissions.PRINCIPAL_CREATE,
            scope="/sftp",
        ),
    )

    assert response.status_code == 422
    assert "Traceback" not in response.text


def test_api_rejects_invalid_role_names(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    response = request(
        client,
        "POST",
        "/roles",
        json={"name": "customer.a.upload", "linux_group": "sftp_customer_a_upload"},
        headers=create_principal_with_admin_permission(
            session_factory,
            username="invalid-role-name-admin",
            permission=permissions.ACCESS_ROLE_CREATE,
            scope="/sftp",
        ),
    )

    assert response.status_code == 422
    assert "Traceback" not in response.text


def test_folder_and_grant_creation_allow_parent_scope(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username="folder-grant-parent-scope-access-state-admin",
    )
    role = request(
        client,
        "POST",
        "/roles",
        json={"name": "customer_a_upload", "linux_group": "sftp_customer_a_upload"},
        headers=access_state_headers,
    ).json()
    headers = create_desired_state_admin_headers(
        session_factory,
        username="customer-a-desired-state-admin",
        scope="/sftp/customer-a",
    )

    folder_response = request(
        client,
        "POST",
        "/folders",
        json={
            "path": "/sftp/customer-a/inbound",
            "owner": "alice",
            "group": "sftp_customer_a_upload",
            "mode": 0o770,
        },
        headers=headers,
    )
    assert folder_response.status_code == 201

    grant_response = request(
        client,
        "POST",
        "/permission-grants",
        json={
            "role_id": role["id"],
            "folder_id": folder_response.json()["id"],
            "permission": "write",
        },
        headers=headers,
    )

    assert grant_response.status_code == 201
    assert desired_state_counts(session_factory) == (1, 1)


def test_folder_and_grant_lists_filter_to_authorized_folder_scope(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username="folder-grant-filter-access-state-admin",
    )
    writer_headers = create_desired_state_admin_headers(
        session_factory,
        username="all-customers-desired-state-admin",
    )
    folders = []
    grants = []
    for customer in ("a", "b"):
        role = request(
            client,
            "POST",
            "/roles",
            json={"name": f"customer_{customer}_upload", "linux_group": f"sftp_customer_{customer}_upload"},
            headers=access_state_headers,
        ).json()
        folder = request(
            client,
            "POST",
            "/folders",
            json={
                "path": f"/sftp/customer-{customer}/inbound",
                "owner": "alice",
                "group": f"sftp_customer_{customer}_upload",
                "mode": 0o770,
            },
            headers=writer_headers,
        ).json()
        grant = request(
            client,
            "POST",
            "/permission-grants",
            json={"role_id": role["id"], "folder_id": folder["id"], "permission": "write"},
            headers=writer_headers,
        ).json()
        folders.append(folder)
        grants.append(grant)

    reader_headers = create_principal_with_admin_permissions(
        session_factory,
        username="customer-a-desired-state-reader",
        granted_permissions=(permissions.FOLDER_READ, permissions.GRANT_READ),
        scope="/sftp/customer-a",
    )

    folder_list_response = request(client, "GET", "/folders", headers=reader_headers)
    grant_list_response = request(client, "GET", "/permission-grants", headers=reader_headers)
    allowed_detail_response = request(client, "GET", f"/folders/{folders[0]['id']}", headers=reader_headers)
    denied_detail_response = request(client, "GET", f"/folders/{folders[1]['id']}", headers=reader_headers)

    assert folder_list_response.json() == [folders[0]]
    assert grants[0] in grant_list_response.json()
    assert grants[1] not in grant_list_response.json()
    assert "/sftp/customer-b/inbound" not in folder_list_response.text
    assert allowed_detail_response.status_code == 200
    assert denied_detail_response.status_code == 403
    assert "/sftp/customer-b/inbound" not in denied_detail_response.text


@pytest.mark.parametrize(
    "denial_case",
    [
        "missing_principal",
        "unknown_principal",
        "inactive_principal",
        "end_user",
        "missing_permission",
        "scope_mismatch",
        "revoked_assignment",
        "inactive_role",
    ],
)
def test_folder_creation_denial_does_not_modify_desired_state(
    denial_case: str,
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    response = request(
        client,
        "POST",
        "/folders",
        json={
            "path": "/sftp/customer-a/inbound",
            "owner": "alice",
            "group": "sftp_customer_a_upload",
            "mode": 0o770,
        },
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.FOLDER_CREATE,
            requested_scope="/sftp/customer-a/inbound",
        ),
    )

    assert response.status_code in {401, 403}
    assert desired_state_counts(session_factory) == (0, 0)


@pytest.mark.parametrize(
    "denial_case",
    [
        "missing_principal",
        "unknown_principal",
        "inactive_principal",
        "end_user",
        "missing_permission",
        "scope_mismatch",
        "revoked_assignment",
        "inactive_role",
    ],
)
def test_grant_creation_denial_does_not_modify_desired_state(
    denial_case: str,
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username="grant-denial-access-state-admin",
    )
    role = request(
        client,
        "POST",
        "/roles",
        json={"name": "customer_a_upload", "linux_group": "sftp_customer_a_upload"},
        headers=access_state_headers,
    ).json()
    folder = request(
        client,
        "POST",
        "/folders",
        json={
            "path": "/sftp/customer-a/inbound",
            "owner": "alice",
            "group": "sftp_customer_a_upload",
            "mode": 0o770,
        },
        headers=create_principal_with_admin_permission(
            session_factory,
            username="grant-denial-folder-admin",
            permission=permissions.FOLDER_CREATE,
            scope="/sftp",
        ),
    ).json()

    response = request(
        client,
        "POST",
        "/permission-grants",
        json={"role_id": role["id"], "folder_id": folder["id"], "permission": "write"},
        headers=operational_read_denial_headers(
            session_factory,
            denial_case=denial_case,
            required_permission=permissions.GRANT_CREATE,
            requested_scope="/sftp/customer-a/inbound",
        ),
    )

    assert response.status_code in {401, 403}
    assert desired_state_counts(session_factory) == (1, 0)


def test_api_rejects_unsafe_folder_paths(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    response = request(
        client,
        "POST",
        "/folders",
        json={
            "path": "/etc/passwd",
            "owner": "alice",
            "group": "sftp_customer_a_upload",
            "mode": 0o750,
        },
        headers=create_principal_with_admin_permission(
            session_factory,
            username="unsafe-folder-path-admin",
            permission=permissions.FOLDER_CREATE,
            scope="/sftp",
        ),
    )

    assert response.status_code == 422
    assert "Traceback" not in response.text


def test_api_rejects_invalid_permission_values(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username="invalid-grant-access-state-admin",
    )
    role = request(
        client,
        "POST",
        "/roles",
        json={"name": "customer_a_upload", "linux_group": "sftp_customer_a_upload"},
        headers=access_state_headers,
    ).json()
    desired_state_headers = create_desired_state_admin_headers(
        session_factory,
        username="invalid-grant-admin",
    )
    folder = request(
        client,
        "POST",
        "/folders",
        json={
            "path": "/sftp/customer-a/inbound",
            "owner": "alice",
            "group": "sftp_customer_a_upload",
            "mode": 0o770,
        },
        headers=desired_state_headers,
    ).json()

    response = request(
        client,
        "POST",
        "/permission-grants",
        json={"role_id": role["id"], "folder_id": folder["id"], "permission": "delete"},
        headers=desired_state_headers,
    )

    assert response.status_code == 422
    assert "Traceback" not in response.text


def test_api_not_found_errors_do_not_expose_stack_traces(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    response = request(
        client,
        "GET",
        "/users/missing-user",
        headers=create_principal_with_admin_permission(
            session_factory,
            username="missing-user-reader",
            permission=permissions.PRINCIPAL_READ,
            scope="/sftp",
        ),
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "user not found: missing-user"}
    assert "Traceback" not in response.text


def test_list_and_get_endpoints(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    access_state_headers = create_access_state_admin_headers(
        session_factory,
        username="list-get-access-state-admin",
    )
    user = request(client, "POST", "/users", json={"username": "alice"}, headers=access_state_headers).json()
    role = request(
        client,
        "POST",
        "/roles",
        json={"name": "customer_a_upload", "linux_group": "sftp_customer_a_upload"},
        headers=access_state_headers,
    ).json()
    desired_state_headers = create_desired_state_admin_headers(
        session_factory,
        username="list-get-desired-state-admin",
    )
    folder = request(
        client,
        "POST",
        "/folders",
        json={
            "path": "/sftp/customer-a/inbound",
            "owner": "alice",
            "group": "sftp_customer_a_upload",
            "mode": 0o770,
        },
        headers=desired_state_headers,
    ).json()

    assert request(client, "GET", "/users", headers=access_state_headers).json() == [user]
    assert request(client, "GET", f"/users/{user['id']}", headers=access_state_headers).json() == user
    assert request(client, "GET", "/roles", headers=access_state_headers).json() == [role]
    assert request(client, "GET", f"/roles/{role['id']}", headers=access_state_headers).json() == role
    assert request(client, "GET", "/folders", headers=desired_state_headers).json() == [folder]
    assert request(client, "GET", f"/folders/{folder['id']}", headers=desired_state_headers).json() == folder


@pytest.mark.parametrize("decision", ["reject", "cancel", "retire"])
def test_job_review_decision(client: TestClient, session_factory: sessionmaker[Session], decision: str) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permissions(
        session_factory, username="reviewer", granted_permissions=(permissions.JOB_READ, permissions.JOB_APPROVE, permissions.JOB_REAPPROVE))
    path = f"/jobs/{job_id}/decision"
    body = {"decision": decision, "reason": "Replaced plan"}
    if decision == "reject":
        body["action_id"] = action_id
    if decision == "retire":
        with session_factory() as session:
            job = JobRepository(session).get(job_id)
            assert job
            job.status = "failed"
            session.commit()
    assert request(client, "POST", path, json={**body, "reason": " "}, headers=headers).status_code == 422
    response = request(client, "POST", path, json=body, headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["status"] == {"reject": "rejected", "cancel": "cancelled", "retire": "retired"}[decision]
    assert request(client, "POST", path, json=body, headers=headers).status_code == 409
    assert request(client, "POST", f"/jobs/{job_id}/actions/{action_id}/reapprove",
                   json={"reason": "replay"}, headers=headers).status_code == 409
    with session_factory() as session:
        action = JobActionRepository(session).get(action_id)
        assert action and action.lifecycle_closed and not action.approved
        event, = [e for e in AuditEventRepository(session).list() if e.action == "job_" + decision]
        assert event.actor == "reviewer"


def test_withdraw_approval(client: TestClient, session_factory: sessionmaker[Session]) -> None:
    job_id, action_id = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permissions(
        session_factory, username="reviewer", granted_permissions=(permissions.JOB_READ, permissions.JOB_APPROVE, permissions.JOB_REAPPROVE))
    path = f"/jobs/{job_id}/decision"
    body = dict(decision="withdraw", reason="Review again", action_id=action_id)
    approve = f"/jobs/{job_id}/actions/{action_id}/approve"
    assert request(client, "POST", path, json=body, headers=headers).status_code == 409
    assert request(client, "POST", approve, json={"reason": "ok"}, headers=headers).status_code == 200
    reader = create_principal_with_admin_permission(session_factory, username="reader")
    assert request(client, "POST", path, json=body, headers=reader).status_code == 403
    assert request(client, "POST", path, json=body, headers=headers).status_code == 200
    with session_factory() as session:
        action = JobActionRepository(session).get(action_id)
        assert action and not action.approved and action.apply_status == "withdrawn"
    assert request(client, "POST", approve, json={"reason": "fresh"}, headers=headers).status_code == 409
    assert request(client, "POST", approve.replace("/approve", "/reapprove"),
                   json={"reason": "fresh"}, headers=headers).status_code == 200


def test_rejection_closes_ordered_remainder_only(
    client: TestClient, session_factory: sessionmaker[Session],
) -> None:
    job_id, first = create_persisted_job_action(session_factory)
    headers = create_principal_with_admin_permissions(
        session_factory, username="reviewer", granted_permissions=(permissions.JOB_READ, permissions.JOB_APPROVE))
    with session_factory() as session:
        repo = JobActionRepository(session)
        source = repo.get(first)
        assert source
        source.apply_status = "applied"
        remaining = [repo.create(job_id=job_id, action_index=index, action_kind=source.action_kind,
                                 canonical_action_kind=source.canonical_action_kind, action=source.action,
                                 planned_action_hash=source.planned_action_hash, resource_scope=source.resource_scope,
                                 managed_root=source.managed_root, resource_type=source.resource_type)
                     for index in (10, 11)]
        target = remaining[0].id
        session.commit()
    path = f"/jobs/{job_id}/decision"
    assert request(client, "POST", path, json=dict(decision="cancel", reason="late"), headers=headers).status_code == 409
    response = request(client, "POST", path, json=dict(decision="reject", action_id=target, reason="changed"),
                       headers=headers)
    assert response.status_code == 200, response.text
    with session_factory() as session:
        actions = JobActionRepository(session).list_for_job(job_id)
        assert [a.apply_status for a in actions] == ["applied", "rejected", "cancelled"]


@pytest.mark.parametrize("bulk", [False, True])
def test_verified_empty_reconciliation_completes(
    monkeypatch: pytest.MonkeyPatch,
    workflow_reconcile_client: TestClient,
    session_factory: sessionmaker[Session],
    bulk: bool,
) -> None:
    from sftp_access_manager.core.application_services import ReadOnlyManagementService
    from unittest.mock import Mock

    ids = list(create_bulk_workflow_reconcile_users(session_factory))
    headers = create_principal_with_admin_permissions(
        session_factory, username="empty-operator", scope="/sftp",
        granted_permissions=(permissions.PRINCIPAL_READ, permissions.RECONCILE_PLAN_READ, permissions.JOB_CREATE),
    )
    monkeypatch.setattr(ReadOnlyManagementService, "generate_reconcile_plan_for_user",
                        Mock(return_value=ActionPlan(actions=(), dry_run=True)))
    verified = Mock()
    monkeypatch.setattr(ReadOnlyManagementService, "verify_unchanged", verified)
    if bulk:
        response = request(workflow_reconcile_client, "POST", "/users/workflows/reconcile-job",
                           json={"user_ids": ids, "reason": "empty plan"}, headers=headers)
    else:
        response = request(workflow_reconcile_client, "POST", f"/users/{ids[0]}/workflow/reconcile-job",
                           headers=headers)
    assert response.status_code == 201
    verified.assert_called_once()
    body = response.json()
    assert body["job_status"] == "succeeded" and body["action_count"] == 0
    with session_factory() as session:
        job = JobRepository(session).get(body["job_id"])
        assert job and job.status == "succeeded" and job.result == {"action_count": 0}


@pytest.mark.parametrize("case", ["valid", "root", "path", "workflow", "user", "group", "mixed", "unbound"])
def test_membership_only_review_needs_matching_root(case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from sftp_access_manager.api.app import job_authorization_scopes
    from sftp_access_manager.database.models import Job, JobAction
    from unittest.mock import Mock

    path = "/sftp/a"
    job = Job(id="job", root_id="a", kind="reconcile", dry_run=False,
              payload={"workflow": "user_reconcile", "managed_root": path, "username": "alice"})
    action = JobAction(job_id="job", canonical_action_kind="add_group_membership", action_kind="add_user_to_group",
                       action={"parameters": {"username": "alice", "group": "sftp_reports"}})
    actions = [action]
    with Session() as db:
        db.info.update(root_id="a", root_path=path)
        if case == "root":
            db.info["root_id"] = "b"
        if case == "path":
            job.payload["managed_root"] = "/sftp/b"
        if case == "workflow":
            job.payload["workflow"] = "other"
        if case == "user":
            job.payload["username"] = "bob"
        if case == "group":
            action.action = {"parameters": {"username": "alice", "group": "wheel"}}
        if case == "mixed":
            actions.append(JobAction(job_id="job", canonical_action_kind="create_group", action_kind="create_group"))
        if case == "unbound":
            db.info.clear()
        monkeypatch.setattr(JobRepository, "get", Mock(return_value=job))
        assert job_authorization_scopes(actions, session=db) == ((path,) if case == "valid" else ("",))
