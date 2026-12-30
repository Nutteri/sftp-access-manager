"""Unit tests for read-only drift detection."""

from collections.abc import Iterator, Sequence

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.drift import DriftDetectionService, DriftRepositories
from sftp_access_manager.core.models import ActionKind
from sftp_access_manager.core.readiness import drift_items_for_user
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import (
    FolderRepository,
    InboundAuthorizedKeyRepository,
    PermissionGrantRepository,
    RoleRepository,
    ServiceAccountIdentityKeyRepository,
    UserRepository,
)
from sftp_access_manager.linux.executor import CommandResult
from sftp_access_manager.linux.inventory import LinuxInventoryService


class DriftFakeExecutor:
    """Fake command executor for drift tests."""

    def __init__(self, outputs: dict[tuple[str, ...], str], failures: set[tuple[str, ...]] | None = None) -> None:
        self.outputs = outputs
        self.failures = failures or set()
        self.commands: list[tuple[str, ...]] = []

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
        self.commands.append(command)
        if command in self.failures:
            return CommandResult(args=command, returncode=1, stdout="", stderr="stat: No such file or directory", dry_run=False)
        return CommandResult(args=command, returncode=0, stdout=self.outputs[command], stderr="", dry_run=False)


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with session_factory() as session:
        yield session


def create_desired_policy(session: Session) -> tuple[str, str, str]:
    """Create desired user, role, folder, membership, and permission grant."""
    users = UserRepository(session)
    roles = RoleRepository(session)
    folders = FolderRepository(session)
    grants = PermissionGrantRepository(session)
    alice = users.create(username="alice")
    role = roles.create(name="customer_a_upload", linux_group="sftp_customer_a_upload")
    users.add_role(alice, role)
    folder = folders.create(
        path="/sftp/customer-a/inbound",
        owner="alice",
        group="sftp_customer_a_upload",
        mode=0o770,
    )
    grants.create(role=role, folder=folder, permission="write")
    session.commit()
    return alice.id, role.id, folder.id


def drift_service(
    session: Session,
    executor: DriftFakeExecutor,
    *,
    include_authorized_keys: bool = False,
    expected_selinux_context: str | None = "system_u:object_r:ssh_home_t:s0",
) -> DriftDetectionService:
    """Build drift service."""
    inbound_keys = InboundAuthorizedKeyRepository(session) if include_authorized_keys else None
    return DriftDetectionService(
        DriftRepositories(
            users=UserRepository(session),
            roles=RoleRepository(session),
            folders=FolderRepository(session),
            permission_grants=PermissionGrantRepository(session),
            inbound_authorized_keys=inbound_keys,
        ),
        LinuxInventoryService(executor),
        managed_roots=("/sftp",),
        expected_selinux_context=expected_selinux_context,
    )


def create_authorized_key_user(session: Session, *, enabled: bool = True) -> str:
    """Create a desired user with one inbound authorized key."""
    users = UserRepository(session)
    keys = InboundAuthorizedKeyRepository(session)
    alice = users.create(username="alice")
    keys.create(
        user_id=alice.id,
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftdesiredkey1234567890",
        fingerprint="SHA256:desired",
        label="Alice laptop",
        enabled=enabled,
    )
    session.commit()
    return alice.id


def create_managed_sftp_root(session: Session, *, with_grant: bool = False) -> tuple[str, str]:
    """Create one desired managed-user SFTP root and optional ACL grant."""
    users = UserRepository(session)
    folders = FolderRepository(session)
    root = folders.create(path="/sftp/alice", owner="alice", group="sftp_users", mode=0o750)
    alice = users.create(username="alice", sftp_root_folder=root)
    if with_grant:
        role = RoleRepository(session).create(name="home_access", linux_group="sftp_home_access")
        PermissionGrantRepository(session).create(role=role, folder=root, permission="read")
    session.commit()
    return alice.id, root.id


def managed_sftp_root_outputs(
    *,
    owner: str = "alice",
    group: str = "sftp_users",
    mode: str = "750",
    acl: str | None = None,
) -> dict[tuple[str, ...], str]:
    """Build read-only inventory output for one existing managed-user SFTP root."""
    return {
        ("getent", "passwd"): "alice:x:1001:1001:Alice:/sftp/alice:/sbin/nologin\n",
        ("getent", "group"): "root:x:0:\nsftp_home_access:x:2000:\n",
        ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice"): (
            f"/sftp/alice\tdirectory\t{owner}\t{group}\t{mode}\t4096\n"
        ),
        ("getfacl", "--absolute-names", "/sftp/alice"): acl
        or (
            "# file: /sftp/alice\n"
            "user::rwx\n"
            "group::r-x\n"
            "mask::r-x\n"
            "other::---\n"
        ),
    }


def authorized_keys_outputs(
    content: str,
    *,
    stat_failure: bool = False,
    cat_failure: bool = False,
) -> tuple[dict[tuple[str, ...], str], set[tuple[str, ...]]]:
    """Build fake read-only inventory outputs for authorized_keys drift."""
    outputs = {
        ("getent", "passwd"): "alice:x:1001:1001:Alice:/sftp/alice:/sbin/nologin\n",
        ("getent", "group"): "root:x:0:\n",
        ("getent", "passwd", "alice"): "alice:x:1001:1001:Alice:/sftp/alice:/sbin/nologin\n",
        ("cat", "/sftp/alice/.ssh/authorized_keys"): content,
    }
    stat_command = ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice/.ssh/authorized_keys")
    failures: set[tuple[str, ...]] = set()
    if stat_failure:
        failures.add(stat_command)
    else:
        outputs[stat_command] = "/sftp/alice/.ssh/authorized_keys\tregular file\talice\talice\t600\t128\n"
    if cat_failure:
        failures.add(("cat", "/sftp/alice/.ssh/authorized_keys"))
    return outputs, failures


def test_drift_report_detects_missing_users_groups_and_folders(session: Session) -> None:
    create_desired_policy(session)
    executor = DriftFakeExecutor(
        {
            ("getent", "passwd"): "root:x:0:0:root:/root:/bin/bash\n",
            ("getent", "group"): "root:x:0:\n",
        },
        failures={("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/customer-a/inbound")},
    )

    report = drift_service(session, executor).generate_report()

    assert report.has_drift is True
    assert [item.resource_type for item in report.items] == ["user", "group", "folder"]
    assert [item.suggested_planned_action.kind.value for item in report.items] == [
        "create_user",
        "create_group",
        "ensure_directory",
    ]


def test_drift_report_detects_missing_managed_sftp_root(session: Session) -> None:
    user_id, _ = create_managed_sftp_root(session)
    stat_command = ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice")
    executor = DriftFakeExecutor(
        {
            ("getent", "passwd"): "alice:x:1001:1001:Alice:/sftp/alice:/sbin/nologin\n",
            ("getent", "group"): "root:x:0:\n",
        },
        failures={stat_command},
    )

    report = drift_service(session, executor, expected_selinux_context=None).generate_report()

    assert len(report.items) == 1
    item = report.items[0]
    assert item.resource_type == "managed_sftp_root"
    assert item.resource_id == user_id
    assert item.actual_state == {"exists": False}
    assert item.suggested_planned_action is not None
    assert item.suggested_planned_action.kind.value == "ensure_directory"
    assert item.suggested_planned_action.parameters == {"path": "/sftp/alice", "mode": 0o750}


def test_missing_user_action_uses_linked_managed_sftp_root_scope(session: Session) -> None:
    create_managed_sftp_root(session)
    executor = DriftFakeExecutor(
        managed_sftp_root_outputs()
        | {
            ("getent", "passwd"): "root:x:0:0:root:/root:/bin/bash\n",
        }
    )

    report = drift_service(session, executor, expected_selinux_context=None).generate_report()

    assert [item.resource_type for item in report.items] == ["user"]
    assert report.items[0].suggested_planned_action is not None
    assert report.items[0].suggested_planned_action.parameters == {
        "username": "alice",
        "resource_scope": "/sftp/alice",
    }


def test_drift_report_detects_managed_sftp_root_ownership_mismatch_without_remediation(session: Session) -> None:
    create_managed_sftp_root(session)

    report = drift_service(
        session,
        DriftFakeExecutor(managed_sftp_root_outputs(owner="bob", group="wrong_group")),
        expected_selinux_context=None,
    ).generate_report()

    assert [item.resource_type for item in report.items] == ["managed_sftp_root_ownership"]
    assert report.items[0].actual_state == {"owner": "bob", "group": "wrong_group"}
    assert report.items[0].suggested_planned_action is None


def test_drift_report_detects_managed_sftp_root_mode_mismatch_without_remediation(session: Session) -> None:
    create_managed_sftp_root(session)

    report = drift_service(
        session,
        DriftFakeExecutor(managed_sftp_root_outputs(mode="700")),
        expected_selinux_context=None,
    ).generate_report()

    assert [item.resource_type for item in report.items] == ["managed_sftp_root_mode"]
    assert report.items[0].actual_state == {"mode": 0o700}
    assert report.items[0].suggested_planned_action is None


def test_drift_report_reports_shared_missing_managed_sftp_root_for_each_user(session: Session) -> None:
    users = UserRepository(session)
    root = FolderRepository(session).create(path="/sftp/shared", owner="alice", group="sftp_users", mode=0o750)
    users.create(username="alice", sftp_root_folder=root)
    users.create(username="bob", sftp_root_folder=root)
    session.commit()
    stat_command = ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/shared")

    report = drift_service(
        session,
        DriftFakeExecutor(
            {
                ("getent", "passwd"): (
                    "alice:x:1001:1001:Alice:/sftp/shared:/sbin/nologin\n"
                    "bob:x:1002:1002:Bob:/sftp/shared:/sbin/nologin\n"
                ),
                ("getent", "group"): "root:x:0:\n",
            },
            failures={stat_command},
        ),
        expected_selinux_context=None,
    ).generate_report()

    assert [item.message for item in report.items] == [
        "Managed SFTP root is missing for alice: /sftp/shared",
        "Managed SFTP root is missing for bob: /sftp/shared",
    ]


def test_last_grant_removed_reports_only_managed_group_entries(session: Session) -> None:
    create_managed_sftp_root(session, with_grant=True)
    grants = PermissionGrantRepository(session)
    grant, = grants.list()
    grants.set_enabled(grant, False, actor="admin", reason="retire")
    session.commit()
    unrelated = (
        "# file: /sftp/alice\nuser::rwx\ngroup::r-x\nuser:sftp_home_access:rwx\n"
        "group:external:rwx\ndefault:group:external:rwx\n"
    )
    host = DriftFakeExecutor(managed_sftp_root_outputs(
        acl=unrelated + "group:sftp_home_access:r-x\ndefault:group:sftp_home_access:r-x\n"
    ))
    service = drift_service(session, host, expected_selinux_context=None)
    report = service.generate_report()
    assert [item.resource_type for item in report.items] == ["acl", "default_acl"]
    for item in report.items:
        assert item.severity == "high"
        assert item.desired_state["present"] is False
        assert item.desired_state["group"] == "sftp_home_access"
        action = item.suggested_planned_action
        assert action is not None and action.destructive and action.requires_approval
        assert action.kind == (ActionKind.REMOVE_ACL if item.resource_type == "acl" else ActionKind.REMOVE_DEFAULT_ACL)
        assert action.parameters["expected_permissions"] == "r-x"
    host.outputs = managed_sftp_root_outputs(acl=unrelated)
    assert not service.generate_report().items


def test_overlapping_grants_reconcile_once_and_fall_back_after_revocation(session: Session) -> None:
    create_managed_sftp_root(session, with_grant=True)
    grants = PermissionGrantRepository(session)
    read, = grants.list()
    manage = grants.create(role=read.role, folder=read.folder, permission="manage")
    write = grants.create(role=read.role, folder=read.folder, permission="write")
    session.commit()
    host = DriftFakeExecutor(managed_sftp_root_outputs(
        acl="# file: /sftp/alice\ngroup:sftp_home_access:rwx\ndefault:group:sftp_home_access:rwx\n"
    ))
    service = drift_service(session, host, expected_selinux_context=None)
    assert not service.generate_report().items
    assert host.commands.count(("getfacl", "--absolute-names", "/sftp/alice")) == 1
    grants.set_enabled(manage, False, actor="admin", reason="retire")
    session.commit()
    assert not service.generate_report().items
    grants.set_enabled(write, False, actor="admin", reason="retire")
    session.commit()
    report = service.generate_report()
    assert [item.resource_type for item in report.items] == ["acl", "default_acl"]
    for item in report.items:
        assert item.suggested_planned_action is not None
        assert item.suggested_planned_action.parameters["permissions"] == "r-x"


def test_unexpected_acl_affects_role_member_even_without_current_folder_grant(session: Session) -> None:
    create_managed_sftp_root(session, with_grant=True)
    users = UserRepository(session)
    bob = users.create(username="bob")
    grants = PermissionGrantRepository(session)
    grant, = grants.list()
    users.add_role(bob, grant.role)
    grants.set_enabled(grant, False, actor="admin", reason="retire")
    session.commit()
    session.expire_all()
    outputs = managed_sftp_root_outputs(acl="# file: /sftp/alice\ngroup:sftp_home_access:rwx\n")
    outputs[("getent", "passwd")] += "bob:x:1002:1002:Bob:/sftp/bob:/sbin/nologin\n"
    outputs[("getent", "group")] = "sftp_home_access:x:2000:bob\n"
    report = drift_service(session, DriftFakeExecutor(outputs), expected_selinux_context=None).generate_report()
    assert [item.resource_type for item in drift_items_for_user(bob, report)] == ["acl"]


def test_failed_acl_inventory_does_not_suggest_writes(session: Session) -> None:
    create_managed_sftp_root(session, with_grant=True)
    host = DriftFakeExecutor(
        managed_sftp_root_outputs(), failures={("getfacl", "--absolute-names", "/sftp/alice")}
    )
    report = drift_service(session, host, expected_selinux_context=None).generate_report()
    assert [item.resource_type for item in report.items] == ["acl_inventory"]
    assert report.items[0].suggested_planned_action is None


def test_drift_report_detects_missing_managed_sftp_root_acl(session: Session) -> None:
    create_managed_sftp_root(session, with_grant=True)
    outputs = managed_sftp_root_outputs(
        acl=(
            "# file: /sftp/alice\n"
            "user::rwx\n"
            "group::r-x\n"
            "default:group:sftp_home_access:r-x\n"
            "mask::r-x\n"
            "other::---\n"
        )
    )

    report = drift_service(session, DriftFakeExecutor(outputs), expected_selinux_context=None).generate_report()

    assert [item.resource_type for item in report.items] == ["acl"]
    assert report.items[0].suggested_planned_action is not None
    assert report.items[0].suggested_planned_action.kind.value == "set_acl"


def test_drift_report_detects_missing_managed_sftp_root_default_acl(session: Session) -> None:
    create_managed_sftp_root(session, with_grant=True)
    outputs = managed_sftp_root_outputs(
        acl=(
            "# file: /sftp/alice\n"
            "user::rwx\n"
            "group:sftp_home_access:r-x\n"
            "mask::r-x\n"
            "other::---\n"
        )
    )

    report = drift_service(session, DriftFakeExecutor(outputs), expected_selinux_context=None).generate_report()

    assert [item.resource_type for item in report.items] == ["default_acl"]
    assert report.items[0].suggested_planned_action is not None
    assert report.items[0].suggested_planned_action.kind.value == "set_default_acl"


def test_drift_report_detects_membership_acl_and_selinux_mismatch(session: Session) -> None:
    create_desired_policy(session)
    executor = DriftFakeExecutor(
        {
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
    )

    report = drift_service(session, executor).generate_report()

    assert [item.resource_type for item in report.items] == [
        "group_membership",
        "acl",
        "default_acl",
        "selinux_context",
    ]
    assert report.items[0].suggested_planned_action.kind.value == "add_user_to_group"
    assert report.items[1].suggested_planned_action.parameters == {
        "path": "/sftp/customer-a/inbound",
        "target_type": "group",
        "target": "sftp_customer_a_upload",
        "permissions": "rwx",
        "acl_entry": "group:sftp_customer_a_upload:rwx",
    }
    assert report.items[2].suggested_planned_action.kind.value == "set_default_acl"
    assert report.items[2].suggested_planned_action.parameters == {
        "path": "/sftp/customer-a/inbound",
        "target_type": "group",
        "target": "sftp_customer_a_upload",
        "permissions": "rwx",
        "acl_entry": "default:group:sftp_customer_a_upload:rwx",
    }
    assert report.items[3].desired_state == {
        "path": "/sftp/customer-a/inbound",
        "context": "system_u:object_r:ssh_home_t:s0",
    }
    assert report.items[3].actual_state == {"context": "system_u:object_r:wrong_t:s0"}


def test_empty_managed_role_still_reports_last_member(session: Session) -> None:
    users = UserRepository(session)
    alice = users.create(username="alice")
    role = RoleRepository(session).create(name="upload", linux_group="sftp_upload")
    users.add_role(alice, role)
    users.remove_role(alice, role)
    session.commit()
    host = DriftFakeExecutor({
        ("getent", "passwd"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin",
        ("getent", "group"): "sftp_upload:x:2000:alice\nother:x:2001:alice",
    })
    service = drift_service(session, host, expected_selinux_context=None)
    item, = service.generate_report().items
    assert item.resource_id == "alice:sftp_upload"
    action = item.suggested_planned_action
    assert action is not None and action.kind is ActionKind.REMOVE_USER_FROM_GROUP
    assert action.destructive and action.requires_approval
    host.outputs[("getent", "group")] = "sftp_upload:x:2000:\nother:x:2001:alice"
    assert not service.generate_report().items


def test_drift_report_detects_unexpected_group_membership(session: Session) -> None:
    create_desired_policy(session)
    executor = DriftFakeExecutor(
        {
            ("getent", "passwd"): (
                "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n"
                "bob:x:1002:1002:Bob:/home/bob:/sbin/nologin\n"
            ),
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
    )

    report = drift_service(session, executor, expected_selinux_context=None).generate_report()

    assert [item.resource_type for item in report.items] == ["group_membership"]
    assert report.items[0].message == "User bob is unexpectedly a member of sftp_customer_a_upload"
    assert report.items[0].desired_state == {
        "username": "bob",
        "group": "sftp_customer_a_upload",
        "member": False,
    }
    assert report.items[0].suggested_planned_action.kind.value == "remove_user_from_group"
    assert report.items[0].suggested_planned_action.destructive is True


def test_drift_report_is_empty_when_actual_state_matches_desired(session: Session) -> None:
    create_desired_policy(session)
    executor = DriftFakeExecutor(
        {
            ("getent", "passwd"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group"): "sftp_customer_a_upload:x:2000:alice\n",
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
            ("sestatus",): "SELinux status: enabled\nCurrent mode: enforcing\nLoaded policy name: targeted\n",
            ("ls", "-Zd", "/sftp/customer-a/inbound"): (
                "system_u:object_r:ssh_home_t:s0 /sftp/customer-a/inbound\n"
            ),
        }
    )

    report = drift_service(session, executor).generate_report()

    assert report.has_drift is False
    assert report.items == ()


def test_drift_report_detects_missing_default_group_acl(session: Session) -> None:
    create_desired_policy(session)
    executor = DriftFakeExecutor(
        {
            ("getent", "passwd"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group"): "sftp_customer_a_upload:x:2000:alice\n",
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/customer-a/inbound"): (
                "/sftp/customer-a/inbound\tdirectory\talice\tsftp_customer_a_upload\t770\t4096\n"
            ),
            ("getfacl", "--absolute-names", "/sftp/customer-a/inbound"): (
                "# file: /sftp/customer-a/inbound\n"
                "user::rwx\n"
                "group:sftp_customer_a_upload:rwx\n"
                "mask::rwx\n"
                "other::---\n"
            ),
        }
    )

    report = drift_service(session, executor, expected_selinux_context=None).generate_report()

    assert [item.resource_type for item in report.items] == ["default_acl"]
    assert report.items[0].message == "Default ACL is missing for group sftp_customer_a_upload on /sftp/customer-a/inbound"
    assert report.items[0].suggested_planned_action.kind.value == "set_default_acl"
    assert report.items[0].suggested_planned_action.parameters == {
        "path": "/sftp/customer-a/inbound",
        "target_type": "group",
        "target": "sftp_customer_a_upload",
        "permissions": "rwx",
        "acl_entry": "default:group:sftp_customer_a_upload:rwx",
    }


def test_drift_report_detects_mismatched_default_group_acl(session: Session) -> None:
    create_desired_policy(session)
    executor = DriftFakeExecutor(
        {
            ("getent", "passwd"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group"): "sftp_customer_a_upload:x:2000:alice\n",
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/customer-a/inbound"): (
                "/sftp/customer-a/inbound\tdirectory\talice\tsftp_customer_a_upload\t770\t4096\n"
            ),
            ("getfacl", "--absolute-names", "/sftp/customer-a/inbound"): (
                "# file: /sftp/customer-a/inbound\n"
                "user::rwx\n"
                "group:sftp_customer_a_upload:rwx\n"
                "default:group:sftp_customer_a_upload:r-x\n"
                "mask::rwx\n"
                "other::---\n"
            ),
        }
    )

    report = drift_service(session, executor, expected_selinux_context=None).generate_report()

    assert [item.resource_type for item in report.items] == ["default_acl"]
    assert report.items[0].message == (
        "Default ACL permissions for sftp_customer_a_upload on /sftp/customer-a/inbound are incorrect"
    )
    assert report.items[0].actual_state == {"permissions": "r-x", "group": "sftp_customer_a_upload"}


def test_drift_report_does_not_emit_default_acl_for_file_target(session: Session) -> None:
    create_desired_policy(session)
    executor = DriftFakeExecutor(
        {
            ("getent", "passwd"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group"): "sftp_customer_a_upload:x:2000:alice\n",
            ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/customer-a/inbound"): (
                "/sftp/customer-a/inbound\tregular file\talice\tsftp_customer_a_upload\t660\t128\n"
            ),
            ("getfacl", "--absolute-names", "/sftp/customer-a/inbound"): (
                "# file: /sftp/customer-a/inbound\n"
                "user::rw-\n"
                "group:sftp_customer_a_upload:rwx\n"
                "mask::rwx\n"
                "other::---\n"
            ),
        }
    )

    report = drift_service(session, executor, expected_selinux_context=None).generate_report()

    assert report.items == ()


def test_drift_report_detects_missing_authorized_keys_file(session: Session) -> None:
    create_authorized_key_user(session)
    outputs, failures = authorized_keys_outputs("", stat_failure=True)
    executor = DriftFakeExecutor(outputs, failures=failures)

    report = drift_service(
        session,
        executor,
        include_authorized_keys=True,
        expected_selinux_context=None,
    ).generate_report()

    assert [item.resource_type for item in report.items] == ["authorized_keys"]
    item = report.items[0]
    assert item.message == "authorized_keys file is missing for alice"
    assert item.actual_state == {
        "path": "/sftp/alice/.ssh/authorized_keys",
        "file_exists": False,
        "readable": False,
    }
    assert item.suggested_planned_action.kind.value == "sync_authorized_keys"
    assert "missing_public_keys" not in item.actual_state
    assert item.suggested_planned_action.parameters["desired_keys"] == [
        {
            "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftdesiredkey1234567890",
            "fingerprint": "SHA256:desired",
            "label": "Alice laptop",
        }
    ]


def test_drift_report_detects_missing_desired_authorized_key(session: Session) -> None:
    create_authorized_key_user(session)
    outputs, failures = authorized_keys_outputs("")
    executor = DriftFakeExecutor(outputs, failures=failures)

    report = drift_service(session, executor, include_authorized_keys=True, expected_selinux_context=None).generate_report()

    assert [item.resource_type for item in report.items] == ["authorized_keys"]
    assert report.items[0].message == "authorized_keys is missing desired keys for alice"
    assert report.items[0].actual_state == {
        "path": "/sftp/alice/.ssh/authorized_keys",
        "missing_public_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftdesiredkey1234567890"],
    }


def test_drift_report_detects_unreadable_authorized_keys_file(session: Session) -> None:
    create_authorized_key_user(session)
    outputs, failures = authorized_keys_outputs("", cat_failure=True)
    executor = DriftFakeExecutor(outputs, failures=failures)

    report = drift_service(session, executor, include_authorized_keys=True, expected_selinux_context=None).generate_report()

    assert [item.resource_type for item in report.items] == ["authorized_keys"]
    assert report.items[0].message == "authorized_keys file is not readable for alice"
    assert report.items[0].actual_state == {
        "path": "/sftp/alice/.ssh/authorized_keys",
        "file_exists": True,
        "readable": False,
    }


def test_drift_report_detects_extra_unmanaged_authorized_key_without_delete_action(session: Session) -> None:
    create_authorized_key_user(session)
    outputs, failures = authorized_keys_outputs(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftdesiredkey1234567890 Alice laptop\n"
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftextrakey123456789012 unmanaged\n"
    )
    executor = DriftFakeExecutor(outputs, failures=failures)

    report = drift_service(session, executor, include_authorized_keys=True, expected_selinux_context=None).generate_report()

    assert [item.resource_type for item in report.items] == ["authorized_keys"]
    assert report.items[0].message == "authorized_keys contains unmanaged keys for alice"
    assert report.items[0].actual_state == {
        "path": "/sftp/alice/.ssh/authorized_keys",
        "extra_public_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftextrakey123456789012"],
    }
    assert report.items[0].suggested_planned_action is None


def test_drift_report_plans_remove_for_disabled_managed_authorized_key(session: Session) -> None:
    create_authorized_key_user(session, enabled=False)
    outputs, failures = authorized_keys_outputs(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftdesiredkey1234567890 Alice laptop\n"
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftextrakey123456789012 unmanaged\n"
    )
    executor = DriftFakeExecutor(outputs, failures=failures)

    report = drift_service(session, executor, include_authorized_keys=True, expected_selinux_context=None).generate_report()

    assert [item.resource_type for item in report.items] == ["authorized_keys", "authorized_keys"]
    removal = report.items[0]
    unmanaged = report.items[1]
    assert removal.message == "authorized_keys contains disabled managed key for alice"
    assert removal.suggested_planned_action is not None
    assert removal.suggested_planned_action.kind is ActionKind.REMOVE_AUTHORIZED_KEY
    assert removal.suggested_planned_action.destructive is True
    assert removal.suggested_planned_action.requires_approval is True
    assert removal.suggested_planned_action.parameters["public_key"] == (
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftdesiredkey1234567890"
    )
    assert unmanaged.message == "authorized_keys contains unmanaged keys for alice"
    assert unmanaged.suggested_planned_action is None


def test_drift_report_detects_malformed_authorized_keys_lines(session: Session) -> None:
    create_authorized_key_user(session)
    outputs, failures = authorized_keys_outputs(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftdesiredkey1234567890 Alice laptop\n"
        "malformed line\n"
    )
    executor = DriftFakeExecutor(outputs, failures=failures)

    report = drift_service(session, executor, include_authorized_keys=True, expected_selinux_context=None).generate_report()

    assert [item.resource_type for item in report.items] == ["authorized_keys"]
    assert report.items[0].message == "authorized_keys contains malformed lines for alice"
    assert report.items[0].actual_state == {
        "path": "/sftp/alice/.ssh/authorized_keys",
        "parse_errors": [
            {
                "line_number": 2,
                "line": "malformed line",
                "message": "unsupported or malformed authorized_keys line: malformed",
            }
        ],
    }


def test_drift_report_has_no_authorized_keys_drift_when_matching(session: Session) -> None:
    create_authorized_key_user(session)
    outputs, failures = authorized_keys_outputs(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftdesiredkey1234567890 Alice laptop\n"
    )
    executor = DriftFakeExecutor(outputs, failures=failures)

    report = drift_service(session, executor, include_authorized_keys=True, expected_selinux_context=None).generate_report()

    assert report.items == ()


def test_drift_report_compares_authorized_keys_without_comments(session: Session) -> None:
    users = UserRepository(session)
    inbound_keys = InboundAuthorizedKeyRepository(session)
    alice = users.create(username="alice")
    key_identity = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftcommentkey1234567890"
    inbound_keys.create(
        user_id=alice.id,
        public_key=f"{key_identity} stored DB comment",
        fingerprint="SHA256:comment",
        label="Alice laptop",
    )
    session.commit()
    outputs, failures = authorized_keys_outputs(f"{key_identity} file comment\n")
    executor = DriftFakeExecutor(outputs, failures=failures)

    report = drift_service(session, executor, include_authorized_keys=True, expected_selinux_context=None).generate_report()

    assert report.items == ()


def test_drift_report_excludes_disabled_desired_authorized_keys_and_service_identity_keys(session: Session) -> None:
    user_id = create_authorized_key_user(session, enabled=False)
    ServiceAccountIdentityKeyRepository(session).create(
        user_id=user_id,
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdriftservicekey1234567890",
        private_key_reference="secret://sftp/alice/identity",
        fingerprint="SHA256:service",
    )
    session.commit()
    outputs, failures = authorized_keys_outputs("")
    executor = DriftFakeExecutor(outputs, failures=failures)

    report = drift_service(session, executor, include_authorized_keys=True, expected_selinux_context=None).generate_report()

    assert report.items == ()
    assert executor.commands == [
        ("getent", "passwd"),
        ("getent", "group"),
        ("getent", "passwd", "alice"),
        ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice/.ssh/authorized_keys"),
        ("cat", "/sftp/alice/.ssh/authorized_keys"),
    ]
