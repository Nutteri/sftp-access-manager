"""End-to-end validation for the M1 operational workflow."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator, Sequence
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from tests.authorized_app import DEVELOPMENT_PRINCIPAL_HEADER, create_app
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import (
    AdministrativePermissionRepository,
    AdministrativeRoleAssignmentRepository,
    AdministrativeRoleRepository,
    AdministrativeScopeRepository,
    AuditEventRepository,
    JobActionRepository,
    PrincipalRepository,
)
from sftp_access_manager.linux.executor import CommandFailedError, CommandResult
from sftp_access_manager.rbac import permissions
from sftp_access_manager.worker.apply import WorkerApplyService

PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEintegrationworkflowkey1234567890"


class StatefulOperationalExecutor:
    """Stateful fake executor that models read-only inventory and safe worker mutations."""

    enable_real_execution = True

    def __init__(self, managed_root: str) -> None:
        self.managed_root = managed_root
        self.users: dict[str, dict[str, str]] = {
            "root": {
                "uid": "0",
                "gid": "0",
                "gecos": "root",
                "home": "/root",
                "shell": "/bin/bash",
            }
        }
        self.groups: dict[str, set[str]] = {"root": set(), "sftp_upload": {"alice"}}
        self.directories: dict[str, dict[str, object]] = {
            f"{managed_root}/shared": {"owner": "alice", "group": "sftp_upload", "mode": 0o770}
        }
        self.acls: dict[str, set[tuple[str, str, str, bool]]] = {}
        self.authorized_keys: dict[str, str] = {}
        self.commands: list[tuple[str, ...]] = []
        self.mutation_commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        """Run a fake command against in-memory Linux state."""
        command = tuple(args)
        self.commands.append(command)
        if command and command[0] in {"useradd", "groupadd", "usermod", "mkdir", "setfacl", "chown", "chmod"}:
            self.mutation_commands.append(command)
        result = self._run(command)
        if result.returncode != 0 and command[0] in {"getent", "stat", "id"}:
            raise CommandFailedError(result)
        return result

    def _run(self, command: tuple[str, ...]) -> CommandResult:
        if command == ("getent", "passwd"):
            return self._ok(command, "\n".join(self._passwd_line(username) for username in sorted(self.users)) + "\n")
        if len(command) == 3 and command[:2] == ("getent", "passwd"):
            username = command[2]
            if username not in self.users:
                return self._missing(command, f"user not found: {username}")
            return self._ok(command, f"{self._passwd_line(username)}\n")
        if command == ("getent", "group"):
            return self._ok(command, "\n".join(self._group_line(group) for group in sorted(self.groups)) + "\n")
        if len(command) == 3 and command[:2] == ("getent", "group"):
            group = command[2]
            if group not in self.groups:
                return self._missing(command, f"group not found: {group}")
            return self._ok(command, f"{self._group_line(group)}\n")
        if len(command) == 3 and command[:2] == ("id", "-nG"):
            username = command[2]
            if username not in self.users:
                return self._missing(command, f"user not found: {username}")
            memberships = sorted(group for group, members in self.groups.items() if username in members)
            return self._ok(command, " ".join(memberships) + "\n")
        if len(command) >= 4 and command[:3] == ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s"):
            return self._stat_metadata(command, command[3])
        if len(command) >= 4 and command[:3] == ("stat", "-c", "%n"):
            path = command[3]
            return self._ok(command, f"{path}\n") if path in self.directories else self._missing(command, f"missing: {path}")
        if len(command) >= 4 and command[:3] == ("stat", "-c", "%F"):
            path = command[3]
            return self._ok(command, "directory\n") if path in self.directories else self._missing(command, f"missing: {path}")
        if len(command) == 3 and command[:2] == ("getfacl", "--absolute-names"):
            path = command[2]
            if path not in self.directories:
                return self._missing(command, f"missing: {path}")
            return self._ok(command, self._facl(path))
        if command == ("sestatus",):
            return self._ok(command, "SELinux status: disabled\n")
        if len(command) == 3 and command[:2] == ("ls", "-Zd"):
            return self._ok(command, f"unconfined_u:object_r:user_home_t:s0 {command[2]}\n")
        if len(command) == 2 and command[0] == "cat":
            content = self.authorized_keys.get(command[1])
            if content is None:
                return self._missing(command, f"missing: {command[1]}")
            return self._ok(command, content)
        if command[0] == "useradd":
            return self._useradd(command)
        if command[0] == "groupadd":
            group = command[1]
            self.groups.setdefault(group, set())
            return self._ok(command)
        if command[:2] == ("usermod", "-aG"):
            group, username = command[2], command[3]
            self.groups.setdefault(group, set()).add(username)
            return self._ok(command)
        if command[0] == "mkdir":
            return self._mkdir(command)
        if command[0] == "setfacl":
            return self._setfacl(command)
        if command[0] == "chown":
            return self._chown(command)
        if command[0] == "chmod":
            return self._chmod(command)
        return self._missing(command, f"unsupported command: {' '.join(command)}")

    def atomic_write_text_file(self, path: str, content: str, *, mode: int):
        """Atomically update fake authorized_keys state."""
        from sftp_access_manager.linux.executor import AtomicFileUpdateResult

        self.authorized_keys[path] = content
        self.mutation_commands.append(("atomic_write", path))
        return AtomicFileUpdateResult(path=path, bytes_written=len(content.encode("utf-8")), mode=mode)

    def _useradd(self, command: tuple[str, ...]) -> CommandResult:
        username = command[-1]
        self.users[username] = {
            "uid": str(1000 + len(self.users)),
            "gid": str(1000 + len(self.users)),
            "gecos": username,
            "home": f"{self.managed_root}/{username}",
            "shell": command[command.index("--shell") + 1],
        }
        return self._ok(command)

    def _mkdir(self, command: tuple[str, ...]) -> CommandResult:
        path = command[-1]
        mode = int(command[command.index("-m") + 1], 8) if "-m" in command else 0o750
        username = Path(path).name if not path.endswith("/.ssh") else Path(path).parent.name
        self.directories[path] = {
            "owner": username,
            "group": "sftp_upload",
            "mode": mode,
        }
        if not path.endswith("/.ssh"):
            self.authorized_keys[f"{path}/.ssh/authorized_keys"] = f"{PUBLIC_KEY} Alice laptop\n"
        return self._ok(command)

    def _setfacl(self, command: tuple[str, ...]) -> CommandResult:
        default = "-d" in command
        path = command[-1]
        entry = command[-2]
        _entry_type, group, perms = entry.split(":")
        self.acls.setdefault(path, set()).add(("group", group, perms, default))
        return self._ok(command)

    def _chown(self, command: tuple[str, ...]) -> CommandResult:
        path = command[2]
        owner = command[1].split(":", maxsplit=1)[0]
        if path in self.directories:
            self.directories[path]["owner"] = owner
        return self._ok(command)

    def _chmod(self, command: tuple[str, ...]) -> CommandResult:
        path = command[2]
        if path in self.directories:
            self.directories[path]["mode"] = int(command[1], 8)
        return self._ok(command)

    def _stat_metadata(self, command: tuple[str, ...], path: str) -> CommandResult:
        metadata = self.directories.get(path)
        if metadata is None:
            if path.endswith("/.ssh/authorized_keys") and path in self.authorized_keys:
                return self._ok(command, f"{path}\tregular file\talice\talice\t600\t128\n")
            return self._missing(command, f"missing: {path}")
        return self._ok(
            command,
            f"{path}\tdirectory\t{metadata['owner']}\t{metadata['group']}\t{int(metadata['mode']):o}\t4096\n",
        )

    def _facl(self, path: str) -> str:
        lines = [
            f"# file: {path}",
            "user::rwx",
            "group::r-x",
            "mask::rwx",
            "other::---",
        ]
        for _entry_type, group, perms, default in sorted(self.acls.get(path, set())):
            prefix = "default:" if default else ""
            lines.append(f"{prefix}group:{group}:{perms}")
        return "\n".join(lines) + "\n"

    def _passwd_line(self, username: str) -> str:
        user = self.users[username]
        return f"{username}:x:{user['uid']}:{user['gid']}:{user['gecos']}:{user['home']}:{user['shell']}"

    def _group_line(self, group: str) -> str:
        return f"{group}:x:2000:{','.join(sorted(self.groups[group]))}"

    def _ok(self, command: tuple[str, ...], stdout: str = "") -> CommandResult:
        return CommandResult(args=command, returncode=0, stdout=stdout, stderr="", dry_run=False)

    def _missing(self, command: tuple[str, ...], stderr: str) -> CommandResult:
        return CommandResult(args=command, returncode=1, stdout="", stderr=stderr, dry_run=False)


@pytest.fixture
def session_factory() -> Iterator[sessionmaker[Session]]:
    """Create an isolated database for one operational workflow test."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def request(
    client: TestClient,
    method: str,
    url: str,
    *,
    json: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """Send a request with the test client."""
    async def send() -> httpx.Response:
        transport = httpx.ASGITransport(app=client.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as async_client:
            return await async_client.request(method, url, json=json, headers=headers)

    return asyncio.run(send())


def create_admin_headers(
    session_factory: sessionmaker[Session],
    *,
    username: str,
    granted_permissions: tuple[str, ...],
    scope: str,
) -> dict[str, str]:
    """Create one administrative principal with one scoped role."""
    with session_factory() as session:
        principal = PrincipalRepository(session).create(
            principal_type="administrative_user",
            username=username,
            is_active=True,
        )
        role = AdministrativeRoleRepository(session).create(name=f"{username}_role")
        permissions_repo = AdministrativePermissionRepository(session)
        for permission in granted_permissions:
            permission_row = permissions_repo.get_by_name(permission) or permissions_repo.create(name=permission)
            AdministrativeRoleRepository(session).attach_permission(role, permission_row)
        scopes = AdministrativeScopeRepository(session)
        scope_row = scopes.get_by_value(scope_value=scope) or scopes.create(scope_value=scope)
        AdministrativeRoleAssignmentRepository(session).create(principal=principal, role=role, scope=scope_row)
        session.commit()
    return {DEVELOPMENT_PRINCIPAL_HEADER: username}


def create_desired_state(client: TestClient, session_factory: sessionmaker[Session], managed_root: str) -> str:
    """Create desired user, role, folder, grant, and inbound key metadata through APIs."""
    desired_headers = create_admin_headers(
        session_factory,
        username="workflow-desired-admin",
        granted_permissions=(
            permissions.PRINCIPAL_CREATE,
            permissions.FOLDER_CREATE,
            permissions.ACCESS_ROLE_CREATE,
            permissions.ACCESS_ROLE_ASSIGN_MEMBER,
            permissions.GRANT_CREATE,
            permissions.AUTHORIZED_KEY_CREATE,
        ),
        scope=managed_root,
    )
    root_folder = request(
        client,
        "POST",
        "/folders",
        json={"path": f"{managed_root}/alice", "owner": "alice", "group": "sftp_upload", "mode": 0o750},
        headers=desired_headers,
    )
    assert root_folder.status_code == 201
    user = request(
        client,
        "POST",
        "/users",
        json={"username": "alice", "sftp_root_folder_id": root_folder.json()["id"]},
        headers=desired_headers,
    )
    assert user.status_code == 201
    role = request(
        client,
        "POST",
        "/roles",
        json={"name": "upload", "linux_group": "sftp_upload"},
        headers=desired_headers,
    )
    assert role.status_code == 201
    assignment = request(client, "POST", f"/users/{user.json()['id']}/roles/{role.json()['id']}", headers=desired_headers)
    assert assignment.status_code == 200
    shared_folder = request(
        client,
        "POST",
        "/folders",
        json={"path": f"{managed_root}/shared", "owner": "alice", "group": "sftp_upload", "mode": 0o770},
        headers=desired_headers,
    )
    assert shared_folder.status_code == 201
    grant = request(
        client,
        "POST",
        "/permission-grants",
        json={"role_id": role.json()["id"], "folder_id": shared_folder.json()["id"], "permission": "write"},
        headers=desired_headers,
    )
    assert grant.status_code == 201
    key = request(
        client,
        "POST",
        f"/users/{user.json()['id']}/authorized-keys",
        json={
            "public_key": PUBLIC_KEY,
            "fingerprint": "SHA256:integrationworkflow",
            "label": "integration key",
            "enabled": True,
        },
        headers=desired_headers,
    )
    assert key.status_code == 201
    return str(user.json()["id"])


def workflow_headers(session_factory: sessionmaker[Session], *, username: str, managed_root: str) -> dict[str, str]:
    """Return headers for an operator allowed to run the M1 workflow."""
    return create_admin_headers(
        session_factory,
        username=username,
        granted_permissions=(
            permissions.PRINCIPAL_READ,
            permissions.RECONCILE_PLAN_READ,
            permissions.JOB_CREATE,
            permissions.JOB_READ,
            permissions.JOB_APPROVE,
        ),
        scope=managed_root,
    )


def action_ids_for_job(session_factory: sessionmaker[Session], job_id: str) -> list[str]:
    """Return persisted action IDs for one job."""
    with session_factory() as session:
        return [action.id for action in JobActionRepository(session).list_for_job(job_id)]


def test_operational_workflow_reaches_healthy_readiness(
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validate readiness -> workflow job -> approval -> worker -> audit -> healthy readiness."""
    managed_root = "/srv/sftp-m1-validation"
    monkeypatch.setattr("sftp_access_manager.linux.filesystem.ensure_no_symlink_escape", lambda *args, **kwargs: None)
    executor = StatefulOperationalExecutor(managed_root)
    client = TestClient(create_app(session_factory=session_factory, managed_root=managed_root, inventory_executor=executor))
    user_id = create_desired_state(client, session_factory, managed_root)
    headers = workflow_headers(session_factory, username="workflow-operator", managed_root=managed_root)

    readiness_before = request(client, "GET", f"/users/{user_id}/readiness", headers=headers)
    assert readiness_before.status_code == 200
    assert readiness_before.json()["overall_status"] == "failed"
    before_issues = {check["issue_type"] for check in readiness_before.json()["checks"] if check["issue_type"]}
    assert {"missing_user", "missing_managed_root", "missing_acl", "missing_default_acl"}.issubset(before_issues)

    next_steps = request(client, "GET", f"/users/{user_id}/next-steps", headers=headers)
    assert next_steps.status_code == 200
    assert {"create_user", "create_directory", "set_acl", "set_default_acl"}.issubset(
        {step["step_type"] for step in next_steps.json()["next_steps"]}
    )

    job_response = request(client, "POST", f"/users/{user_id}/workflow/reconcile-job", headers=headers)
    assert job_response.status_code == 201
    assert executor.mutation_commands == []
    job_id = job_response.json()["job_id"]
    assert job_response.json()["job_status"] == "pending"
    assert set(job_response.json()["action_types"]).issuperset({"create_user", "create_directory", "set_acl", "set_default_acl"})

    job_actions = request(client, "GET", f"/jobs/{job_id}/actions", headers=headers)
    assert job_actions.status_code == 200
    actions = job_actions.json()["actions"]
    assert actions
    assert all(action["approved"] is False for action in actions)
    assert all(action["apply_status"] == "pending" for action in actions)
    persisted_action_ids = action_ids_for_job(session_factory, job_id)

    with session_factory() as session:
        skipped = WorkerApplyService(
            session,
            executor=executor,
            managed_roots=(managed_root,),
            real_execution_enabled=True,
        ).apply_approved_job_actions(job_id, actor="worker")
    assert skipped.applied_count == 0
    assert skipped.skipped_count == len(persisted_action_ids)

    for action_id in persisted_action_ids:
        approval = request(
            client,
            "POST",
            f"/jobs/{job_id}/actions/{action_id}/approve",
            json={"actor": "ignored", "reason": "M1 validation"},
            headers=headers,
        )
        assert approval.status_code == 200, approval.text
    mutation_count_after_approval = len(executor.mutation_commands)

    with session_factory() as session:
        summary = WorkerApplyService(
            session,
            executor=executor,
            managed_roots=(managed_root,),
            real_execution_enabled=True,
        ).apply_approved_job_actions(job_id, actor="worker")
    assert len(executor.mutation_commands) > mutation_count_after_approval
    assert summary.failed_count == 0
    assert summary.refused_count == 0
    assert summary.applied_count == len(persisted_action_ids)

    history = request(client, "GET", f"/users/{user_id}/workflow-events?job_id={job_id}", headers=headers)
    assert history.status_code == 200
    history_types = {event["event_type"] for event in history.json()["events"]}
    assert {
        "workflow_reconcile_job_created",
        "job_action_approved",
        "worker_action_applied",
    }.issubset(history_types)

    readiness_after = request(client, "GET", f"/users/{user_id}/readiness", headers=headers)
    assert readiness_after.status_code == 200
    assert readiness_after.json()["overall_status"] == "healthy"
    assert all(check["status"] == "healthy" for check in readiness_after.json()["checks"])

    with session_factory() as session:
        audit_actions = [event.action for event in AuditEventRepository(session).list()]
    assert "workflow_reconcile_job_created" in audit_actions
    assert "apply_approval_recorded" in audit_actions
    assert "apply_action_applied" in audit_actions
    assert "worker_apply_job_completed" in audit_actions


def test_authorized_keys_sync_workflow_closes_drift(
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validate missing authorized_keys drift -> approval -> worker sync -> healthy readiness."""
    managed_root = "/srv/sftp-m2-authorized-keys"
    monkeypatch.setattr("sftp_access_manager.linux.filesystem.ensure_no_symlink_escape", lambda *args, **kwargs: None)
    executor = StatefulOperationalExecutor(managed_root)
    client = TestClient(create_app(session_factory=session_factory, managed_root=managed_root, inventory_executor=executor))
    user_id = create_desired_state(client, session_factory, managed_root)
    headers = workflow_headers(session_factory, username="authorized-keys-workflow-operator", managed_root=managed_root)

    executor.users["alice"] = {
        "uid": "1001",
        "gid": "1001",
        "gecos": "alice",
        "home": f"{managed_root}/alice",
        "shell": "/sbin/nologin",
    }
    executor.groups["sftp_upload"] = {"alice"}
    executor.directories[f"{managed_root}/alice"] = {"owner": "alice", "group": "sftp_upload", "mode": 0o750}
    executor.directories[f"{managed_root}/shared"] = {"owner": "alice", "group": "sftp_upload", "mode": 0o770}
    executor.acls[f"{managed_root}/shared"] = {
        ("group", "sftp_upload", "rwx", False),
        ("group", "sftp_upload", "rwx", True),
    }

    readiness_before = request(client, "GET", f"/users/{user_id}/readiness", headers=headers)
    assert readiness_before.status_code == 200
    assert readiness_before.json()["overall_status"] == "failed"
    assert "authorized_keys_drift" in {
        check["issue_type"] for check in readiness_before.json()["checks"] if check["issue_type"]
    }

    job_response = request(client, "POST", f"/users/{user_id}/workflow/reconcile-job", headers=headers)
    assert job_response.status_code == 201
    assert job_response.json()["action_types"] == ["sync_authorized_keys"]
    job_id = job_response.json()["job_id"]
    action_ids = action_ids_for_job(session_factory, job_id)
    assert len(action_ids) == 1

    for action_id in action_ids:
        approval = request(
            client,
            "POST",
            f"/jobs/{job_id}/actions/{action_id}/approve",
            json={"actor": "ignored", "reason": "M2.1 validation"},
            headers=headers,
        )
        assert approval.status_code == 200, approval.text

    with session_factory() as session:
        summary = WorkerApplyService(
            session,
            executor=executor,
            managed_roots=(managed_root,),
            real_execution_enabled=True,
        ).apply_approved_job_actions(job_id, actor="worker")

    assert summary.applied_count == 1
    assert summary.failed_count == 0
    assert executor.authorized_keys[f"{managed_root}/alice/.ssh/authorized_keys"] == f"{PUBLIC_KEY}\n"

    readiness_after = request(client, "GET", f"/users/{user_id}/readiness", headers=headers)
    assert readiness_after.status_code == 200
    assert readiness_after.json()["overall_status"] == "healthy"
    next_steps_after = request(client, "GET", f"/users/{user_id}/next-steps", headers=headers)
    assert next_steps_after.status_code == 200
    assert next_steps_after.json()["next_steps"] == []


def test_bulk_workflow_planning_creates_review_state_only(
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validate the fleet selection -> bulk reconcile job segment without execution."""
    managed_root = "/srv/sftp-m1-bulk-validation"
    monkeypatch.setattr("sftp_access_manager.linux.filesystem.ensure_no_symlink_escape", lambda *args, **kwargs: None)
    executor = StatefulOperationalExecutor(managed_root)
    client = TestClient(create_app(session_factory=session_factory, managed_root=managed_root, inventory_executor=executor))
    user_id = create_desired_state(client, session_factory, managed_root)
    headers = workflow_headers(session_factory, username="bulk-workflow-operator", managed_root=managed_root)

    response = request(
        client,
        "POST",
        "/users/workflows/reconcile-job",
        json={"user_ids": [user_id], "reason": "bulk validation"},
        headers=headers,
    )

    assert response.status_code == 201
    assert response.json()["user_count"] == 1
    assert response.json()["action_count"] > 0
    assert response.json()["approval_required"] is True
    assert executor.mutation_commands == []
    actions = request(client, "GET", f"/jobs/{response.json()['job_id']}/actions", headers=headers)
    assert actions.status_code == 200
    assert all(action["approved"] is False for action in actions.json()["actions"])
    assert all(action["apply_status"] == "pending" for action in actions.json()["actions"])
