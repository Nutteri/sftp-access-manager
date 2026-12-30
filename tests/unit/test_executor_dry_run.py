"""Unit tests for the dry-run Linux executor."""

from __future__ import annotations

from dataclasses import dataclass, field
import subprocess
from typing import Any

import pytest

from sftp_access_manager.core.models import ActionKind, PlannedAction
from sftp_access_manager.core.policy_engine import UserRoleFolderGrant, plan_user_role_folder_grant
from sftp_access_manager.linux import executor
from sftp_access_manager.linux.executor import (
    ACL_COMMAND_ALLOWLIST,
    AUTHORIZED_KEYS_READ_COMMAND_ALLOWLIST,
    AuthorizedKeysReadOnlyExecutor,
    CommandFailedError,
    CommandNotAllowedError,
    CommandTimeoutError,
    DIRECTORY_CREATION_COMMAND_ALLOWLIST,
    GROUP_CREATION_COMMAND_ALLOWLIST,
    GROUP_MEMBERSHIP_COMMAND_ALLOWLIST,
    InvalidCommandError,
    RealCommandExecutor,
    RealExecutionDisabledError,
    USER_CREATION_COMMAND_ALLOWLIST,
    command_for_action,
    dry_run_action,
    dry_run_plan,
)


@dataclass
class MemoryLogger:
    """Small logger test double."""

    messages: list[str] = field(default_factory=list)

    def info(self, message: str) -> None:
        self.messages.append(message)


@pytest.mark.parametrize(
    ("action", "expected_command", "expected_output"),
    [
        (
            PlannedAction(
                kind=ActionKind.CREATE_GROUP,
                description="Create Linux group",
                parameters={"group": "sftp_customer_a_upload"},
            ),
            ("groupadd", "sftp_customer_a_upload"),
            "DRY RUN: groupadd sftp_customer_a_upload",
        ),
        (
            PlannedAction(
                kind=ActionKind.CREATE_USER,
                description="Create Linux user",
                parameters={"username": "alice"},
            ),
            ("useradd", "alice"),
            "DRY RUN: useradd alice",
        ),
        (
            PlannedAction(
                kind=ActionKind.REMOVE_USER_FROM_GROUP,
                description="Remove Linux group membership",
                parameters={"username": "alice", "group": "sftp_customer_a_upload"},
            ),
            ("gpasswd", "-d", "alice", "sftp_customer_a_upload"),
            "DRY RUN: gpasswd -d alice sftp_customer_a_upload",
        ),
        (
            PlannedAction(
                kind=ActionKind.ENSURE_DIRECTORY,
                description="Ensure managed SFTP root",
                parameters={"path": "/sftp/alice", "mode": 0o750},
            ),
            ("mkdir", "-p", "-m", "0750", "/sftp/alice"),
            "DRY RUN: mkdir -p -m 0750 /sftp/alice",
        ),
        (
            PlannedAction(
                kind=ActionKind.SET_ACL,
                description="Set folder ACL",
                parameters={
                    "path": "/sftp/customer-a/inbound",
                    "target_type": "group",
                    "target": "sftp_customer_a_upload",
                    "permissions": "rwx",
                },
            ),
            ("setfacl", "-m", "g:sftp_customer_a_upload:rwx", "/sftp/customer-a/inbound"),
            "DRY RUN: setfacl -m g:sftp_customer_a_upload:rwx /sftp/customer-a/inbound",
        ),
        (
            PlannedAction(
                kind=ActionKind.SET_DEFAULT_ACL,
                description="Set default folder ACL",
                parameters={
                    "path": "/sftp/customer-a/inbound",
                    "target_type": "group",
                    "target": "sftp_customer_a_upload",
                    "permissions": "rwx",
                },
            ),
            ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:rwx", "/sftp/customer-a/inbound"),
            "DRY RUN: setfacl -d -m g:sftp_customer_a_upload:rwx /sftp/customer-a/inbound",
        ),
    ],
)
def test_dry_run_action_renders_expected_output(
    action: PlannedAction,
    expected_command: tuple[str, ...],
    expected_output: str,
) -> None:
    result = dry_run_action(action)

    assert result.action == action
    assert result.command == expected_command
    assert result.output == expected_output


def test_dry_run_plan_renders_policy_engine_action_plan() -> None:
    plan = plan_user_role_folder_grant(
        UserRoleFolderGrant(
            username="alice",
            role_name="customer_a_upload",
            folder_path="/sftp/customer-a/inbound",
            permission="write",
        ),
        managed_root="/sftp",
    )

    assert [result.output for result in dry_run_plan(plan)] == [
        "DRY RUN: groupadd sftp_customer_a_upload",
        "DRY RUN: useradd alice",
        "DRY RUN: usermod -aG sftp_customer_a_upload alice",
        "DRY RUN: mkdir -p /sftp/customer-a/inbound",
        "DRY RUN: setfacl -m g:sftp_customer_a_upload:rwx /sftp/customer-a/inbound",
    ]


def test_dry_run_action_renders_authorized_keys_as_structured_plan_not_command() -> None:
    action = PlannedAction(
        kind=ActionKind.SYNC_AUTHORIZED_KEYS,
        description="Sync authorized_keys for alice",
        parameters={
            "resource_type": "authorized_keys",
            "action": "sync_authorized_keys",
            "target_user": "alice",
            "target_path": "managed-account://alice/authorized_keys",
            "desired_keys": [
                {
                    "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdryrunkey1234567890",
                    "fingerprint": "SHA256:dryrun",
                    "label": "Alice laptop",
                }
            ],
        },
    )

    result = dry_run_action(action)

    assert result.command == ()
    assert result.output == (
        "DRY RUN: sync_authorized_keys "
        "target_user=alice target_path=managed-account://alice/authorized_keys keys=1"
    )
    assert "private_key" not in str(result.action.parameters)
    assert "private_key_reference" not in str(result.action.parameters)


def test_dry_run_action_renders_authorized_key_removal_as_structured_plan_not_command() -> None:
    action = PlannedAction(
        kind=ActionKind.REMOVE_AUTHORIZED_KEY,
        description="Remove disabled authorized_key for alice",
        parameters={
            "resource_type": "authorized_keys",
            "action": "remove_authorized_key",
            "target_user": "alice",
            "target_path": "managed-account://alice/authorized_keys",
            "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdryrunremovekey1234",
        },
        destructive=True,
        requires_approval=True,
    )

    result = dry_run_action(action)

    assert result.command == ()
    assert result.output == (
        "DRY RUN: remove_authorized_key "
        "target_user=alice target_path=managed-account://alice/authorized_keys"
    )
    assert "private_key" not in str(result.action.parameters)
    assert "private_key_reference" not in str(result.action.parameters)


def test_dry_run_plan_logs_each_rendered_action() -> None:
    logger = MemoryLogger()
    plan = plan_user_role_folder_grant(
        UserRoleFolderGrant(
            username="alice",
            role_name="customer_a_upload",
            folder_path="/sftp/customer-a/inbound",
            permission="write",
        ),
        managed_root="/sftp",
    )

    results = dry_run_plan(plan, logger=logger)

    assert logger.messages == [result.output for result in results]


def test_command_for_action_rejects_missing_required_parameters() -> None:
    action = PlannedAction(
        kind=ActionKind.CREATE_GROUP,
        description="Create Linux group",
        parameters={},
    )

    with pytest.raises(ValueError, match="requires string parameter: group"):
        command_for_action(action)


def test_default_acl_command_uses_no_recursive_or_destructive_flags() -> None:
    action = PlannedAction(
        kind=ActionKind.SET_DEFAULT_ACL,
        description="Set default folder ACL",
        parameters={
            "path": "/sftp/customer-a/inbound",
            "target_type": "group",
            "target": "sftp_customer_a_upload",
            "permissions": "rwx",
        },
    )

    command = command_for_action(action)

    assert command == ("setfacl", "-d", "-m", "g:sftp_customer_a_upload:rwx", "/sftp/customer-a/inbound")
    assert "-R" not in command
    assert "--recursive" not in command
    assert "-x" not in command
    assert "-b" not in command


def test_real_executor_requires_explicit_enablement() -> None:
    real_executor = RealCommandExecutor()

    with pytest.raises(RealExecutionDisabledError, match="disabled"):
        real_executor.run(["getent", "passwd"])


def test_real_executor_rejects_string_commands() -> None:
    real_executor = RealCommandExecutor(enable_real_execution=True)

    with pytest.raises(InvalidCommandError, match="not a string"):
        real_executor.run("getent passwd")  # type: ignore[arg-type]


def test_real_executor_rejects_non_allowlisted_commands() -> None:
    real_executor = RealCommandExecutor(enable_real_execution=True)

    with pytest.raises(CommandNotAllowedError, match="useradd"):
        real_executor.run(["useradd", "alice"])


def test_real_executor_default_allowlist_rejects_cat() -> None:
    real_executor = RealCommandExecutor(enable_real_execution=True)

    with pytest.raises(CommandNotAllowedError, match="cat"):
        real_executor.run(["cat", "/sftp/alice/.ssh/authorized_keys"])


def test_authorized_keys_executor_scopes_cat_to_managed_authorized_keys() -> None:
    class RecordingExecutor:
        def __init__(self) -> None:
            self.commands: list[tuple[str, ...]] = []

        def run(self, args: list[str] | tuple[str, ...]) -> object:
            self.commands.append(tuple(args))
            return object()

    delegate = RecordingExecutor()
    scoped = AuthorizedKeysReadOnlyExecutor(delegate, managed_roots=["/sftp"])

    scoped.run(["cat", "/sftp/alice/.ssh/authorized_keys"])

    assert delegate.commands == [("cat", "/sftp/alice/.ssh/authorized_keys")]
    with pytest.raises(CommandNotAllowedError, match="authorized_keys"):
        scoped.run(["cat", "/sftp/alice/.ssh/config"])
    with pytest.raises(CommandNotAllowedError, match="outside"):
        scoped.run(["cat", "/other/alice/.ssh/authorized_keys"])
    with pytest.raises(InvalidCommandError, match="traversal"):
        scoped.run(["cat", "/sftp/alice/../bob/.ssh/authorized_keys"])


def test_real_executor_default_allowlist_rejects_mkdir() -> None:
    real_executor = RealCommandExecutor(enable_real_execution=True)

    with pytest.raises(CommandNotAllowedError, match="mkdir"):
        real_executor.run(["mkdir", "-p", "/tmp/sftp-manager-test"])


def test_real_executor_can_allow_mkdir_for_directory_creation_feature(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        assert args == ["mkdir", "-p", "/tmp/sftp-manager-test"]
        assert shell is False
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    real_executor = RealCommandExecutor(
        enable_real_execution=True,
        allowed_commands=DIRECTORY_CREATION_COMMAND_ALLOWLIST,
    )

    result = real_executor.run(["mkdir", "-p", "/tmp/sftp-manager-test"])

    assert result.exit_code == 0
    assert result.dry_run is False


def test_real_executor_default_allowlist_rejects_groupadd() -> None:
    real_executor = RealCommandExecutor(enable_real_execution=True)

    with pytest.raises(CommandNotAllowedError, match="groupadd"):
        real_executor.run(["groupadd", "sftp_customer_a_upload"])


def test_real_executor_can_allow_groupadd_for_group_creation_feature(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        assert args == ["groupadd", "sftp_customer_a_upload"]
        assert shell is False
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    real_executor = RealCommandExecutor(
        enable_real_execution=True,
        allowed_commands=GROUP_CREATION_COMMAND_ALLOWLIST,
    )

    result = real_executor.run(["groupadd", "sftp_customer_a_upload"])

    assert result.exit_code == 0
    assert result.dry_run is False


def test_real_executor_can_allow_usermod_for_membership_feature(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        assert args == ["usermod", "-aG", "sftp_customer_a_upload", "alice"]
        assert shell is False
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    real_executor = RealCommandExecutor(
        enable_real_execution=True,
        allowed_commands=GROUP_MEMBERSHIP_COMMAND_ALLOWLIST,
    )

    result = real_executor.run(["usermod", "-aG", "sftp_customer_a_upload", "alice"])

    assert result.exit_code == 0
    assert result.dry_run is False


def test_real_executor_can_allow_setfacl_for_acl_feature(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        assert args == ["setfacl", "-m", "g:sftp_customer_a_upload:rwx", "/tmp/sftp-manager-test"]
        assert shell is False
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    real_executor = RealCommandExecutor(enable_real_execution=True, allowed_commands=ACL_COMMAND_ALLOWLIST)

    result = real_executor.run(["setfacl", "-m", "g:sftp_customer_a_upload:rwx", "/tmp/sftp-manager-test"])

    assert result.exit_code == 0
    assert result.dry_run is False


def test_real_executor_default_allowlist_rejects_useradd() -> None:
    real_executor = RealCommandExecutor(enable_real_execution=True)

    with pytest.raises(CommandNotAllowedError, match="useradd"):
        real_executor.run(["useradd", "alice"])


def test_real_executor_can_allow_useradd_for_user_creation_feature(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        assert args == ["useradd", "--shell", "/sbin/nologin", "--no-create-home", "alice"]
        assert shell is False
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    real_executor = RealCommandExecutor(
        enable_real_execution=True,
        allowed_commands=USER_CREATION_COMMAND_ALLOWLIST,
    )

    result = real_executor.run(["useradd", "--shell", "/sbin/nologin", "--no-create-home", "alice"])

    assert result.exit_code == 0
    assert result.dry_run is False


def test_real_executor_uses_subprocess_run_with_shell_false(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        calls.append(
            {
                "args": args,
                "capture_output": capture_output,
                "text": text,
                "timeout": timeout,
                "shell": shell,
                "check": check,
            }
        )
        return subprocess.CompletedProcess(
            args=args,
            returncode=0,
            stdout="alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            stderr="",
        )

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    real_executor = RealCommandExecutor(enable_real_execution=True, timeout_seconds=3.0)

    result = real_executor.run(["getent", "passwd"])

    assert result.args == ("getent", "passwd")
    assert result.exit_code == 0
    assert result.stdout == "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n"
    assert result.stderr == ""
    assert result.dry_run is False
    assert calls == [
        {
            "args": ["getent", "passwd"],
            "capture_output": True,
            "text": True,
            "timeout": 3.0,
            "shell": False,
            "check": False,
        }
    ]


def test_real_executor_raises_structured_error_for_failed_command(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=args, returncode=2, stdout="", stderr="missing")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    real_executor = RealCommandExecutor(enable_real_execution=True)

    with pytest.raises(CommandFailedError) as exc_info:
        real_executor.run(["stat", "/missing"])

    assert exc_info.value.result.exit_code == 2
    assert exc_info.value.result.stderr == "missing"


def test_real_executor_raises_structured_error_for_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(
        args: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=args, timeout=timeout)

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    real_executor = RealCommandExecutor(enable_real_execution=True, timeout_seconds=1.5)

    with pytest.raises(CommandTimeoutError) as exc_info:
        real_executor.run(["getent", "passwd"])

    assert exc_info.value.args_tuple == ("getent", "passwd")
    assert exc_info.value.timeout_seconds == 1.5
