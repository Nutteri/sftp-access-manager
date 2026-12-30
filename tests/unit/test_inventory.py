"""Unit tests for read-only Linux inventory parsing."""

from collections.abc import Sequence
import subprocess

import pytest

from sftp_access_manager.linux import executor
from sftp_access_manager.linux.executor import CommandResult, DryRunCommandExecutor, RealCommandExecutor
from sftp_access_manager.linux.inventory import (
    LinuxInventoryError,
    LinuxInventoryService,
    parse_authorized_keys,
    parse_getfacl,
    parse_group,
    parse_passwd,
    parse_selinux_context,
    parse_sestatus,
    parse_stat,
)
from sftp_access_manager.config.settings import Settings
from sftp_access_manager.core.application_services import (
    create_authorized_keys_inventory_service,
    create_linux_inventory_service,
)


class FakeExecutor:
    """Fake command executor returning mocked inventory output."""

    def __init__(self, outputs: dict[tuple[str, ...], str]) -> None:
        self.outputs = outputs
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        return CommandResult(
            args=command,
            returncode=0,
            stdout=self.outputs[command],
            stderr="",
            dry_run=False,
        )


class FlexibleFakeExecutor:
    """Fake executor that can return command failures."""

    def __init__(
        self,
        outputs: dict[tuple[str, ...], str],
        failures: dict[tuple[str, ...], str] | None = None,
    ) -> None:
        self.outputs = outputs
        self.failures = failures or {}
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        if command in self.failures:
            return CommandResult(args=command, returncode=1, stdout="", stderr=self.failures[command], dry_run=False)
        return CommandResult(args=command, returncode=0, stdout=self.outputs[command], stderr="", dry_run=False)


def test_parse_passwd_validates_and_sorts_users() -> None:
    users = parse_passwd(
        "root:x:0:0:root:/root:/bin/bash\n"
        "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n"
    )

    assert [user.username for user in users] == ["alice", "root"]
    assert users[0].uid == 1001
    assert users[0].home == "/home/alice"


def test_parse_passwd_rejects_invalid_lines() -> None:
    with pytest.raises(LinuxInventoryError, match="invalid passwd line"):
        parse_passwd("alice:x:1001\n")


def test_parse_group_validates_and_sorts_groups() -> None:
    groups = parse_group("sftp:x:2000:alice,bob\nroot:x:0:\n")

    assert [group.name for group in groups] == ["root", "sftp"]
    assert groups[1].members == ("alice", "bob")


def test_parse_stat_returns_normalized_metadata() -> None:
    metadata = parse_stat("/sftp/customer-a/inbound\tdirectory\troot\tsftp\t770\t4096\n")

    assert metadata.path == "/sftp/customer-a/inbound"
    assert metadata.file_type == "directory"
    assert metadata.mode == 0o770
    assert metadata.size == 4096


def test_parse_getfacl_returns_acl_entries() -> None:
    entries = parse_getfacl(
        "# file: /sftp/customer-a/inbound\n"
        "# owner: root\n"
        "# group: sftp\n"
        "user::rwx\n"
        "group:sftp_customer_a_upload:rwx\n"
        "mask::rwx\n"
        "other::---\n"
    )

    assert entries[1].path == "/sftp/customer-a/inbound"
    assert entries[1].entry_type == "group"
    assert entries[1].qualifier == "sftp_customer_a_upload"
    assert entries[1].permissions == "rwx"


def test_parse_getfacl_rejects_invalid_permissions() -> None:
    with pytest.raises(LinuxInventoryError, match="invalid ACL permissions"):
        parse_getfacl("# file: /sftp/customer-a/inbound\nuser::rwz\n")


def test_parse_authorized_keys_parses_keys_and_reports_malformed_lines() -> None:
    keys, errors = parse_authorized_keys(
        "\n"
        "# comment only\n"
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEvalidkey1234567890 alice laptop\n"
        "ssh-dss AAAABad unsupported\n"
        "not-a-key\n"
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY= ecdsa key\n"
    )

    assert [(key.key_type, key.comment) for key in keys] == [
        ("ssh-ed25519", "alice laptop"),
        ("ecdsa-sha2-nistp256", "ecdsa key"),
    ]
    assert keys[0].public_key == "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEvalidkey1234567890"
    assert [(error.line_number, error.message) for error in errors] == [
        (4, "unsupported or malformed authorized_keys line: ssh-dss"),
        (5, "unsupported or malformed authorized_keys line: not-a-key"),
    ]


def test_parse_sestatus_and_selinux_context() -> None:
    status = parse_sestatus(
        "SELinux status: enabled\n"
        "Current mode: enforcing\n"
        "Loaded policy name: targeted\n"
    )
    context = parse_selinux_context(
        "system_u:object_r:ssh_home_t:s0 /sftp/customer-a/inbound\n",
        "/sftp/customer-a/inbound",
    )

    assert status.enabled is True
    assert status.mode == "enforcing"
    assert status.policy == "targeted"
    assert context == "system_u:object_r:ssh_home_t:s0"


def test_inventory_service_uses_executor_and_normalizes_models() -> None:
    executor = FakeExecutor(
        {
            ("getent", "passwd"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group"): "sftp:x:2000:alice\n",
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/customer-a/inbound"): (
                "/sftp/customer-a/inbound\tdirectory\troot\tsftp\t770\t4096\n"
            ),
            ("getfacl", "--absolute-names", "/sftp/customer-a/inbound"): (
                "# file: /sftp/customer-a/inbound\n"
                "user::rwx\n"
                "group:sftp_customer_a_upload:rwx\n"
                "mask::rwx\n"
                "other::---\n"
            ),
            ("sestatus",): "SELinux status: enabled\nCurrent mode: enforcing\nLoaded policy name: targeted\n",
            ("ls", "-Zd", "/sftp/customer-a/inbound"): (
                "system_u:object_r:ssh_home_t:s0 /sftp/customer-a/inbound\n"
            ),
        }
    )
    service = LinuxInventoryService(executor)

    assert service.users()[0].username == "alice"
    assert service.groups()[0].members == ("alice",)
    assert service.filesystem("/sftp/customer-a/inbound").mode == 0o770
    assert service.acls("/sftp/customer-a/inbound")[1].qualifier == "sftp_customer_a_upload"
    assert service.selinux("/sftp/customer-a/inbound").context == "system_u:object_r:ssh_home_t:s0"


def test_inventory_managed_directory_reports_existing_metadata_and_acls() -> None:
    fake = FlexibleFakeExecutor(
        {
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
    )

    inventory = LinuxInventoryService(fake).managed_directory("/sftp/alice", managed_roots=["/sftp"])

    assert inventory.exists is True
    assert inventory.metadata is not None
    assert inventory.metadata.owner == "alice"
    assert inventory.metadata.group == "sftp_users"
    assert inventory.metadata.mode == 0o750
    assert [(entry.qualifier, entry.permissions, entry.default) for entry in inventory.acl_entries[1:3]] == [
        ("sftp_users", "r-x", False),
        ("sftp_users", "r-x", True),
    ]


def test_inventory_managed_directory_reports_missing_path() -> None:
    stat_command = ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice")
    fake = FlexibleFakeExecutor({}, failures={stat_command: "not found"})

    inventory = LinuxInventoryService(fake).managed_directory("/sftp/alice", managed_roots=["/sftp"])

    assert inventory.path == "/sftp/alice"
    assert inventory.exists is False
    assert inventory.metadata is None
    assert inventory.acl_entries == ()
    assert fake.commands == [stat_command]


def test_inventory_authorized_keys_returns_missing_file_without_cat() -> None:
    fake = FlexibleFakeExecutor(
        {
            ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/sftp/alice:/sbin/nologin\n",
        },
        failures={
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice/.ssh/authorized_keys"): "not found",
        },
    )
    service = LinuxInventoryService(fake)

    inventory = service.authorized_keys("alice", managed_roots=["/sftp"])

    assert inventory.username == "alice"
    assert inventory.path == "/sftp/alice/.ssh/authorized_keys"
    assert inventory.file_exists is False
    assert inventory.readable is False
    assert inventory.keys == ()
    assert fake.commands == [
        ("getent", "passwd", "alice"),
        ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice/.ssh/authorized_keys"),
    ]


def test_inventory_authorized_keys_parses_valid_content_and_errors() -> None:
    fake = FlexibleFakeExecutor(
        {
            ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/sftp/alice:/sbin/nologin\n",
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice/.ssh/authorized_keys"): (
                "/sftp/alice/.ssh/authorized_keys\tregular file\talice\talice\t600\t128\n"
            ),
            ("cat", "/sftp/alice/.ssh/authorized_keys"): (
                "# managed outside this test\n"
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEvalidkey1234567890 Alice laptop\n"
                "\n"
                "bad-key-line\n"
            ),
        }
    )
    service = LinuxInventoryService(fake)

    inventory = service.authorized_keys("alice", managed_roots=["/sftp"])

    assert inventory.file_exists is True
    assert inventory.readable is True
    assert [(key.public_key, key.comment) for key in inventory.keys] == [
        ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEvalidkey1234567890", "Alice laptop")
    ]
    assert [(error.line_number, error.line) for error in inventory.parse_errors] == [(4, "bad-key-line")]
    assert fake.commands == [
        ("getent", "passwd", "alice"),
        ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice/.ssh/authorized_keys"),
        ("cat", "/sftp/alice/.ssh/authorized_keys"),
    ]


def test_inventory_authorized_keys_rejects_path_escape_and_symlink_escape(tmp_path) -> None:
    managed_root = tmp_path / "managed"
    outside = tmp_path / "outside"
    managed_root.mkdir()
    outside.mkdir()
    (managed_root / "alice").symlink_to(outside, target_is_directory=True)
    fake = FlexibleFakeExecutor(
        {
            ("getent", "passwd", "alice"): f"alice:x:1001:1001:Alice:{managed_root / 'alice'}:/sbin/nologin\n",
        }
    )
    service = LinuxInventoryService(fake)

    with pytest.raises(LinuxInventoryError, match="symlink"):
        service.authorized_keys("alice", managed_roots=[str(managed_root)])

    assert fake.commands == [("getent", "passwd", "alice")]


def test_inventory_authorized_keys_rejects_home_outside_managed_roots() -> None:
    fake = FlexibleFakeExecutor(
        {
            ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
        }
    )
    service = LinuxInventoryService(fake)

    with pytest.raises(LinuxInventoryError, match="outside configured managed roots"):
        service.authorized_keys("alice", managed_roots=["/sftp"])


def test_inventory_service_parses_allowed_real_executor_output(monkeypatch: pytest.MonkeyPatch) -> None:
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
    service = LinuxInventoryService(RealCommandExecutor(enable_real_execution=True))

    users = service.users()

    assert users[0].username == "alice"
    assert users[0].uid == 1001


def test_inventory_factory_defaults_to_dry_run_executor() -> None:
    service = create_linux_inventory_service(Settings())

    assert isinstance(service.executor, DryRunCommandExecutor)


@pytest.mark.parametrize(
    ("enable_real_inventory", "real_execution_enabled"),
    [
        (True, False),
        (False, True),
        (False, False),
    ],
)
def test_inventory_factory_requires_both_real_inventory_flags(
    enable_real_inventory: bool,
    real_execution_enabled: bool,
) -> None:
    service = create_linux_inventory_service(
        Settings(
            enable_real_inventory=enable_real_inventory,
            real_execution_enabled=real_execution_enabled,
        )
    )

    assert isinstance(service.executor, DryRunCommandExecutor)


def test_inventory_factory_uses_real_executor_only_when_both_flags_are_enabled() -> None:
    service = create_linux_inventory_service(
        Settings(enable_real_inventory=True, real_execution_enabled=True)
    )

    assert isinstance(service.executor, RealCommandExecutor)


def test_authorized_keys_inventory_factory_scopes_cat_to_authorized_keys() -> None:
    service = create_authorized_keys_inventory_service(
        Settings(enable_real_inventory=True, real_execution_enabled=True),
        managed_root="/sftp",
    )

    assert "cat" not in RealCommandExecutor(enable_real_execution=True).allowed_commands
    assert service.executor.managed_roots == ("/sftp",)


def test_default_inventory_service_is_dry_run_only() -> None:
    service = LinuxInventoryService(DryRunCommandExecutor())

    with pytest.raises(LinuxInventoryError, match="dry-run mode"):
        service.users()


def test_inventory_rejects_unsafe_paths() -> None:
    service = LinuxInventoryService(FakeExecutor({}))

    with pytest.raises(LinuxInventoryError, match="path must already be normalized"):
        service.filesystem("/sftp/../etc")


@pytest.mark.parametrize("detail", ["No such file or directory", "Permission denied"])
def test_real_stat_failure_distinguishes_absence(detail: str) -> None:
    from unittest.mock import Mock
    from sftp_access_manager.linux.inventory import MissingInventoryPath

    command = Mock()
    command.run.side_effect = executor.CommandFailedError(
        CommandResult(("stat",), 1, "", "stat: " + detail, False))
    with pytest.raises(LinuxInventoryError) as failure:
        LinuxInventoryService(command).filesystem("/srv/sftp/m66box")
    assert isinstance(failure.value, MissingInventoryPath) == (detail == "No such file or directory")
