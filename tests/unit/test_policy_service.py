"""Unit tests for database-backed policy planning."""

from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.models import ActionKind
from sftp_access_manager.core.policy_service import PolicyRepositories, PolicyService
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import (
    FolderRepository,
    InboundAuthorizedKeyRepository,
    PermissionGrantRepository,
    RoleRepository,
    ServiceAccountIdentityKeyRepository,
    UserRepository,
)
from sftp_access_manager.linux.executor import dry_run_plan


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with session_factory() as session:
        yield session


def test_shared_role_plans_one_strongest_acl_for_configured_group(session: Session) -> None:
    users = UserRepository(session)
    roles = RoleRepository(session)
    folders = FolderRepository(session)
    grants = PermissionGrantRepository(session)
    role = roles.create(name="uploads", linux_group="sftp_partners")
    alice = users.create(username="alice")
    users.add_role(alice, role)
    users.add_role(users.create(username="bob"), role)
    folder = folders.create(path="/sftp/shared", owner="alice", group="sftp_partners", mode=0o770)
    for permission in ("write", "manage", "read"):
        grants.create(role=role, folder=folder, permission=permission)
    session.commit()
    service = PolicyService(PolicyRepositories(
        users=users, roles=roles, folders=folders, permission_grants=grants
    ), managed_root="/sftp")
    for plan, names in ((service.plan_all_access(), {"alice", "bob"}), (service.plan_user_access(alice.id), {"alice"})):
        acl, = [action for action in plan.actions if action.kind == ActionKind.SET_ACL]
        assert acl.parameters["acl_entry"] == "group:sftp_partners:rwx"
        assert {
            action.parameters["username"] for action in plan.actions if action.kind == ActionKind.ADD_USER_TO_GROUP
        } == names


def test_policy_service_plans_and_renders_first_access_vertical_slice(session: Session) -> None:
    users = UserRepository(session)
    roles = RoleRepository(session)
    folders = FolderRepository(session)
    permissions = PermissionGrantRepository(session)

    # 1. Create user alice in DB
    alice = users.create(username="alice")

    # 2. Create role customer_a_upload in DB
    role = roles.create(name="customer_a_upload", linux_group="sftp_customer_a_upload")
    users.add_role(alice, role)

    # 3. Create folder /sftp/customer-a/inbound in DB
    folder = folders.create(
        path="/sftp/customer-a/inbound",
        owner="alice",
        group="sftp_customer_a_upload",
        mode=0o770,
    )

    # 4. Create write grant for that role/folder
    permissions.create(role=role, folder=folder, permission="write")
    session.commit()

    # 5. Call policy service
    service = PolicyService(
        PolicyRepositories(
            users=users,
            roles=roles,
            folders=folders,
            permission_grants=permissions,
        ),
        managed_root="/sftp",
    )
    plan = service.plan_all_access()

    # 6. Receive deterministic ActionPlan
    assert plan.dry_run is True
    assert [action.kind for action in plan.actions] == [
        ActionKind.CREATE_GROUP,
        ActionKind.CREATE_USER,
        ActionKind.ADD_USER_TO_GROUP,
        ActionKind.ENSURE_DIRECTORY,
        ActionKind.SET_ACL,
    ]
    assert [action.parameters for action in plan.actions] == [
        {"group": "sftp_customer_a_upload"},
        {"username": "alice"},
        {"username": "alice", "group": "sftp_customer_a_upload"},
        {"path": "/sftp/customer-a/inbound"},
        {
            "path": "/sftp/customer-a/inbound",
            "target_type": "group",
            "target": "sftp_customer_a_upload",
            "permissions": "rwx",
            "acl_entry": "group:sftp_customer_a_upload:rwx",
        },
    ]

    # 7. Render it through dry-run executor
    assert [result.output for result in dry_run_plan(plan)] == [
        "DRY RUN: groupadd sftp_customer_a_upload",
        "DRY RUN: useradd alice",
        "DRY RUN: usermod -aG sftp_customer_a_upload alice",
        "DRY RUN: mkdir -p /sftp/customer-a/inbound",
        "DRY RUN: setfacl -m g:sftp_customer_a_upload:rwx /sftp/customer-a/inbound",
    ]


def test_policy_service_can_plan_single_user_access(session: Session) -> None:
    users = UserRepository(session)
    roles = RoleRepository(session)
    folders = FolderRepository(session)
    permissions = PermissionGrantRepository(session)
    alice = users.create(username="alice")
    bob = users.create(username="bob")
    role = roles.create(name="customer_a_upload", linux_group="sftp_customer_a_upload")
    users.add_role(alice, role)
    folder = folders.create(
        path="/sftp/customer-a/inbound",
        owner="alice",
        group="sftp_customer_a_upload",
        mode=0o770,
    )
    permissions.create(role=role, folder=folder, permission="write")
    session.commit()
    service = PolicyService(
        PolicyRepositories(users=users, roles=roles, folders=folders, permission_grants=permissions),
        managed_root="/sftp",
    )

    alice_plan = service.plan_user_access(alice.id)
    bob_plan = service.plan_user_access(bob.id)

    assert len(alice_plan.actions) == 5
    assert bob_plan.is_empty


def test_policy_service_plans_authorized_keys_for_enabled_inbound_keys_only(session: Session) -> None:
    users = UserRepository(session)
    inbound_keys = InboundAuthorizedKeyRepository(session)
    service_identity_keys = ServiceAccountIdentityKeyRepository(session)
    alice = users.create(username="alice")
    users.create(username="bob")
    enabled_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEpolicyenabledkey1234567890"
    disabled_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEpolicydisabledkey123456789"
    service_identity_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEpolicyservicekey1234567890"
    inbound_keys.create(
        user_id=alice.id,
        public_key=enabled_key,
        fingerprint="SHA256:enabled",
        label="Alice laptop",
    )
    inbound_keys.create(
        user_id=alice.id,
        public_key=disabled_key,
        fingerprint="SHA256:disabled",
        label="Old laptop",
        enabled=False,
    )
    service_identity_keys.create(
        user_id=alice.id,
        public_key=service_identity_key,
        private_key_reference="secret://sftp/alice/identity",
        fingerprint="SHA256:service",
    )
    session.commit()
    service = PolicyService(
        PolicyRepositories(
            users=users,
            roles=RoleRepository(session),
            folders=FolderRepository(session),
            permission_grants=PermissionGrantRepository(session),
            inbound_authorized_keys=inbound_keys,
        ),
        managed_root="/sftp",
    )

    plan = service.plan_all_access()

    assert [action.kind for action in plan.actions] == [ActionKind.SYNC_AUTHORIZED_KEYS]
    action = plan.actions[0]
    assert action.parameters == {
        "resource_type": "authorized_keys",
        "action": "sync_authorized_keys",
        "target_user": "alice",
        "target_path": "managed-account://alice/authorized_keys",
        "desired_keys": [
            {
                "public_key": enabled_key,
                "fingerprint": "SHA256:enabled",
                "label": "Alice laptop",
            }
        ],
    }
    assert disabled_key not in str(action.parameters)
    assert service_identity_key not in str(action.parameters)
    assert "private_key" not in str(action.parameters)
    assert "private_key_reference" not in str(action.parameters)


def test_policy_service_plans_single_user_authorized_keys_without_linux_executor(session: Session) -> None:
    users = UserRepository(session)
    inbound_keys = InboundAuthorizedKeyRepository(session)
    alice = users.create(username="alice")
    public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFzJ5I6+uxvrpKe0WlpvHw86lQzOSofCaeYTBA0s/5s2"
    inbound_keys.create(user_id=alice.id, public_key=public_key, fingerprint="SHA256:single")
    session.commit()
    service = PolicyService(
        PolicyRepositories(
            users=users,
            roles=RoleRepository(session),
            folders=FolderRepository(session),
            permission_grants=PermissionGrantRepository(session),
            inbound_authorized_keys=inbound_keys,
        ),
        managed_root="/sftp",
    )

    plan = service.plan_user_access(alice.id)

    assert [action.kind.value for action in plan.actions] == ["sync_authorized_keys"]
    assert plan.actions[0].parameters["desired_keys"] == [
        {"public_key": public_key, "fingerprint": "SHA256:single", "label": None}
    ]


def test_policy_service_can_plan_only_authorized_keys(session: Session) -> None:
    users = UserRepository(session)
    inbound_keys = InboundAuthorizedKeyRepository(session)
    alice = users.create(username="alice")
    public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEonlyauthkey1234567890"
    inbound_keys.create(user_id=alice.id, public_key=public_key, fingerprint="SHA256:only")
    session.commit()
    service = PolicyService(
        PolicyRepositories(
            users=users,
            roles=RoleRepository(session),
            folders=FolderRepository(session),
            permission_grants=PermissionGrantRepository(session),
            inbound_authorized_keys=inbound_keys,
        ),
        managed_root="/sftp",
    )

    plan = service.plan_authorized_keys()

    assert [action.kind for action in plan.actions] == [ActionKind.SYNC_AUTHORIZED_KEYS]
    assert plan.actions[0].parameters["target_user"] == "alice"


def test_policy_service_does_not_plan_empty_authorized_keys_sync(session: Session) -> None:
    users = UserRepository(session)
    users.create(username="alice")
    session.commit()
    service = PolicyService(
        PolicyRepositories(
            users=users,
            roles=RoleRepository(session),
            folders=FolderRepository(session),
            permission_grants=PermissionGrantRepository(session),
            inbound_authorized_keys=InboundAuthorizedKeyRepository(session),
        ),
        managed_root="/sftp",
    )

    plan = service.plan_authorized_keys()

    assert plan.is_empty


def test_policy_service_normalizes_authorized_key_comments_in_plan(session: Session) -> None:
    users = UserRepository(session)
    inbound_keys = InboundAuthorizedKeyRepository(session)
    alice = users.create(username="alice")
    key_identity = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKPPzBPJym7A1w/XNpviXsxfQt11m83ZlbCjKW+ldZek"
    inbound_keys.create(
        user_id=alice.id,
        public_key=f"{key_identity} first comment",
        fingerprint="SHA256:first",
        label="First",
    )
    with pytest.raises(ValueError, match="cannot be enrolled"):
        inbound_keys.create(
            user_id=alice.id,
            public_key=f"{key_identity} second comment",
            fingerprint="SHA256:second",
            label="Second",
        )
    session.commit()
    service = PolicyService(
        PolicyRepositories(
            users=users,
            roles=RoleRepository(session),
            folders=FolderRepository(session),
            permission_grants=PermissionGrantRepository(session),
            inbound_authorized_keys=inbound_keys,
        ),
        managed_root="/sftp",
    )

    plan = service.plan_authorized_keys()

    assert len(plan.actions) == 1
    assert plan.actions[0].parameters["desired_keys"] == [
        {"public_key": key_identity, "fingerprint": "SHA256:first", "label": "First"}
    ]
