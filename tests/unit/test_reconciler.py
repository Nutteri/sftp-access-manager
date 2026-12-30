"""Unit tests for read-only reconciliation plan generation."""

from collections.abc import Iterator, Sequence

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.drift import DriftDetectionService, DriftRepositories
from sftp_access_manager.core.reconciler import ReconcilerService
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import (
    FolderRepository,
    PermissionGrantRepository,
    RoleRepository,
    UserRepository,
)
from sftp_access_manager.linux.executor import CommandResult
from sftp_access_manager.linux.inventory import LinuxInventoryService
from sftp_access_manager.rbac.action_scope import review_metadata_for_action


class ReconcileFakeExecutor:
    """Fake command executor for reconciliation planning tests."""

    def __init__(self, outputs: dict[tuple[str, ...], str], failures: set[tuple[str, ...]] | None = None) -> None:
        self.outputs = outputs
        self.failures = failures or set()

    def run(self, args: Sequence[str]) -> CommandResult:
        command = tuple(args)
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


def create_policy(session: Session) -> None:
    """Create desired policy for reconciliation planning."""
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


def reconcile_plan(session: Session, executor: ReconcileFakeExecutor) -> list[str]:
    """Generate action kind values from a drift-based reconcile plan."""
    report = DriftDetectionService(
        DriftRepositories(
            users=UserRepository(session),
            roles=RoleRepository(session),
            folders=FolderRepository(session),
            permission_grants=PermissionGrantRepository(session),
        ),
        LinuxInventoryService(executor),
        expected_selinux_context=None,
    ).generate_report()
    plan = ReconcilerService().plan_from_drift_report(report)
    assert plan.dry_run is True
    return [action.kind.value for action in plan.actions]


def base_outputs(*, passwd: str, group: str, acl: str | None = None) -> dict[tuple[str, ...], str]:
    """Build read-only inventory outputs."""
    return {
        ("getent", "passwd"): passwd,
        ("getent", "group"): group,
        ("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/customer-a/inbound"): (
            "/sftp/customer-a/inbound\tdirectory\talice\tsftp_customer_a_upload\t770\t4096\n"
        ),
        ("getfacl", "--absolute-names", "/sftp/customer-a/inbound"): acl
        or (
            "# file: /sftp/customer-a/inbound\n"
            "user::rwx\n"
            "group:sftp_customer_a_upload:rwx\n"
            "default:group:sftp_customer_a_upload:rwx\n"
            "mask::rwx\n"
            "other::---\n"
        ),
    }


def test_reconcile_plan_includes_create_user_for_missing_user(session: Session) -> None:
    create_policy(session)
    executor = ReconcileFakeExecutor(
        base_outputs(
            passwd="root:x:0:0:root:/root:/bin/bash\n",
            group="sftp_customer_a_upload:x:2000:alice\n",
        )
    )

    assert reconcile_plan(session, executor) == ["create_user"]


def test_reconcile_plan_includes_create_group_for_missing_group(session: Session) -> None:
    create_policy(session)
    executor = ReconcileFakeExecutor(
        base_outputs(
            passwd="alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            group="root:x:0:\n",
        )
    )

    assert reconcile_plan(session, executor) == ["create_group"]


def test_reconcile_plan_includes_ensure_directory_for_missing_folder(session: Session) -> None:
    create_policy(session)
    executor = ReconcileFakeExecutor(
        {
            ("getent", "passwd"): "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            ("getent", "group"): "sftp_customer_a_upload:x:2000:alice\n",
        },
        failures={("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/customer-a/inbound")},
    )

    assert reconcile_plan(session, executor) == ["ensure_directory"]


def test_reconcile_plan_includes_set_acl_for_missing_acl(session: Session) -> None:
    create_policy(session)
    executor = ReconcileFakeExecutor(
        base_outputs(
            passwd="alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            group="sftp_customer_a_upload:x:2000:alice\n",
            acl=(
                "# file: /sftp/customer-a/inbound\n"
                "user::rwx\n"
                "group::rwx\n"
                "default:group:sftp_customer_a_upload:rwx\n"
                "mask::rwx\n"
                "other::---\n"
            ),
        )
    )

    assert reconcile_plan(session, executor) == ["set_acl"]


def test_reconcile_plan_includes_set_default_acl_for_missing_default_acl(session: Session) -> None:
    create_policy(session)
    executor = ReconcileFakeExecutor(
        base_outputs(
            passwd="alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n",
            group="sftp_customer_a_upload:x:2000:alice\n",
            acl=(
                "# file: /sftp/customer-a/inbound\n"
                "user::rwx\n"
                "group:sftp_customer_a_upload:rwx\n"
                "mask::rwx\n"
                "other::---\n"
            ),
        )
    )

    assert reconcile_plan(session, executor) == ["set_default_acl"]


def test_reconcile_plan_does_not_include_set_default_acl_for_file_target(session: Session) -> None:
    create_policy(session)
    executor = ReconcileFakeExecutor(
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

    assert reconcile_plan(session, executor) == []


def test_reconcile_plan_marks_unexpected_group_member_destructive(session: Session) -> None:
    create_policy(session)
    executor = ReconcileFakeExecutor(
        base_outputs(
            passwd=(
                "alice:x:1001:1001:Alice:/home/alice:/sbin/nologin\n"
                "bob:x:1002:1002:Bob:/home/bob:/sbin/nologin\n"
            ),
            group="sftp_customer_a_upload:x:2000:alice,bob\n",
        )
    )
    report = DriftDetectionService(
        DriftRepositories(
            users=UserRepository(session),
            roles=RoleRepository(session),
            folders=FolderRepository(session),
            permission_grants=PermissionGrantRepository(session),
        ),
        LinuxInventoryService(executor),
        expected_selinux_context=None,
    ).generate_report()

    plan = ReconcilerService().plan_from_drift_report(report)

    assert [action.kind.value for action in plan.actions] == ["remove_user_from_group"]
    assert plan.actions[0].destructive is True
    assert plan.actions[0].requires_approval is True


def test_reconcile_plan_for_missing_managed_sftp_root_reuses_scoped_directory_creation(session: Session) -> None:
    users = UserRepository(session)
    folders = FolderRepository(session)
    root = folders.create(path="/sftp/alice", owner="alice", group="sftp_users", mode=0o750)
    users.create(username="alice", sftp_root_folder=root)
    session.commit()
    report = DriftDetectionService(
        DriftRepositories(
            users=users,
            roles=RoleRepository(session),
            folders=folders,
            permission_grants=PermissionGrantRepository(session),
        ),
        LinuxInventoryService(
            ReconcileFakeExecutor(
                {
                    ("getent", "passwd"): "alice:x:1001:1001:Alice:/sftp/alice:/sbin/nologin\n",
                    ("getent", "group"): "root:x:0:\n",
                },
                failures={("stat", "-c", "%n\t%F\t%U\t%G\t%a\t%s", "/sftp/alice")},
            )
        ),
        managed_roots=("/sftp",),
        expected_selinux_context=None,
    ).generate_report()

    plan = ReconcilerService().plan_from_drift_report(report)

    assert [action.kind.value for action in plan.actions] == ["ensure_directory"]
    assert plan.actions[0].parameters == {"path": "/sftp/alice", "mode": 0o750}
    review = review_metadata_for_action(plan.actions[0], managed_roots=("/sftp",))
    assert review.resource_type == "folder"
    assert review.resource_scope == "/sftp/alice"
    assert review.managed_root == "/sftp"
