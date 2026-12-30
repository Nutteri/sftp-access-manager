"""Unit tests for SQLAlchemy repositories."""

from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.database.base import Base
from sftp_access_manager.database.models import (
    AuditEvent,
    DbPermission,
    Folder,
    InboundAuthorizedKey,
    Job,
    PermissionGrant,
    Role,
    ServiceAccountIdentityKey,
    User,
)
from sftp_access_manager.database.repositories import (
    FolderRepository,
    InboundAuthorizedKeyRepository,
    PermissionGrantRepository,
    RoleRepository,
    ServiceAccountIdentityKeyRepository,
    UserRepository,
)
from sftp_access_manager.errors.validation import ValidationError


PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEsamplepublickeymaterial1234567890"
SECOND_PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEsamplepublickeymaterialabcdef"


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with session_factory() as session:
        yield session


def test_user_repository_crud(session: Session) -> None:
    repository = UserRepository(session)

    user = repository.create(username="alice")
    session.commit()

    assert user.id
    assert repository.get(user.id) == user
    assert repository.get_by_username("alice") == user
    assert repository.list() == [user]

    repository.update(user, username="alice_upload", enabled=False)
    session.commit()

    assert user.username == "alice_upload"
    assert user.enabled is False

    repository.delete(user)
    session.commit()

    assert repository.get(user.id) is None


def test_user_repository_links_optional_managed_sftp_root_folder(session: Session) -> None:
    folders = FolderRepository(session)
    users = UserRepository(session)
    root = folders.create(
        path="/srv/sftp/alice",
        owner="alice",
        group="alice",
        mode=0o750,
    )

    user = users.create(username="alice", sftp_root_folder=root)
    session.commit()

    assert user.sftp_root_folder_id == root.id
    assert user.sftp_root_folder == root
    assert user.sftp_root_path == "/srv/sftp/alice"


def test_role_repository_crud(session: Session) -> None:
    repository = RoleRepository(session)

    role = repository.create(
        name="customer_a_upload",
        linux_group="sftp_customer_a_upload",
        description="Upload role",
    )
    session.commit()

    assert repository.get(role.id) == role
    assert repository.get_by_name("customer_a_upload") == role
    assert repository.list() == [role]

    repository.update(role, description="Updated role")
    session.commit()

    assert role.description == "Updated role"

    repository.delete(role)
    session.commit()

    assert repository.get(role.id) is None


def test_folder_repository_crud(session: Session) -> None:
    repository = FolderRepository(session)

    folder = repository.create(
        path="/srv/sftp/customer-a/inbound",
        owner="alice",
        group="sftp_customer_a_upload",
        mode=0o770,
    )
    session.commit()

    assert folder.id
    assert repository.get(folder.id) == folder
    assert repository.get_by_path("/srv/sftp/customer-a/inbound") == folder
    assert repository.list() == [folder]

    repository.update(folder, mode=0o750, description="Inbound uploads")
    session.commit()

    assert folder.mode == 0o750
    assert folder.description == "Inbound uploads"

    repository.delete(folder)
    session.commit()

    assert repository.get(folder.id) is None


def test_permission_grant_repository_crud(session: Session) -> None:
    roles = RoleRepository(session)
    folders = FolderRepository(session)
    grants = PermissionGrantRepository(session)
    role = roles.create(name="customer_a_upload", linux_group="sftp_customer_a_upload")
    folder = folders.create(
        path="/srv/sftp/customer-a/inbound",
        owner="alice",
        group="sftp_customer_a_upload",
        mode=0o770,
    )

    grant = grants.create(role=role, folder=folder, permission="write")
    session.commit()

    assert grant.id
    assert grant.permission is DbPermission.WRITE
    assert grant.recursive is False
    assert grants.get(grant.id) == grant
    assert grants.list_for_role(role.id) == [grant]
    assert grants.list_for_folder(folder.id) == [grant]

    grants.update(grant, permission=DbPermission.MANAGE, recursive=True)
    session.commit()

    assert grant.permission is DbPermission.MANAGE
    assert grant.recursive is True

    with pytest.raises(ValueError, match="Disable"):
        grants.delete(grant)
    grants.set_enabled(grant, False, actor="admin", reason="retire")
    grants.delete(grant)
    session.commit()

    assert grants.get(grant.id) is None


def test_permission_grant_repository_rejects_invalid_permission(session: Session) -> None:
    roles = RoleRepository(session)
    folders = FolderRepository(session)
    grants = PermissionGrantRepository(session)
    role = roles.create(name="customer_a_upload", linux_group="sftp_customer_a_upload")
    folder = folders.create(
        path="/srv/sftp/customer-a/inbound",
        owner="alice",
        group="sftp_customer_a_upload",
        mode=0o770,
    )

    with pytest.raises(ValueError):
        grants.create(role=role, folder=folder, permission="delete")


def test_inbound_authorized_key_repository_create_list_get(session: Session) -> None:
    users = UserRepository(session)
    keys = InboundAuthorizedKeyRepository(session)
    user = users.create(username="alice")

    key = keys.create(
        user_id=user.id,
        public_key=PUBLIC_KEY,
        fingerprint="SHA256:client",
        label="Alice laptop",
    )
    session.commit()

    assert key.id
    assert key.user_id == user.id
    assert key.public_key == PUBLIC_KEY
    assert key.fingerprint == "SHA256:client"
    assert key.label == "Alice laptop"
    assert key.enabled is True
    assert keys.get(key.id) == key
    assert keys.list_for_user(user.id) == [key]
    assert keys.list() == [key]


def test_service_account_identity_key_repository_create_list_get(session: Session) -> None:
    users = UserRepository(session)
    keys = ServiceAccountIdentityKeyRepository(session)
    user = users.create(username="svc_sftp")

    key = keys.create(
        user_id=user.id,
        public_key=PUBLIC_KEY,
        private_key_reference="secret://sftp/svc_sftp/identity",
        fingerprint="SHA256:service",
        label="Service identity",
        algorithm="ssh-ed25519",
    )
    session.commit()

    assert key.id
    assert key.user_id == user.id
    assert key.public_key == PUBLIC_KEY
    assert key.private_key_reference == "secret://sftp/svc_sftp/identity"
    assert key.fingerprint == "SHA256:service"
    assert key.algorithm == "ssh-ed25519"
    assert key.enabled is True
    assert keys.get(key.id) == key
    assert keys.list_for_user(user.id) == [key]
    assert keys.list() == [key]


def test_disabled_ssh_keys_remain_stored(session: Session) -> None:
    users = UserRepository(session)
    inbound_keys = InboundAuthorizedKeyRepository(session)
    identity_keys = ServiceAccountIdentityKeyRepository(session)
    user = users.create(username="alice")

    inbound_key = inbound_keys.create(
        user_id=user.id,
        public_key=PUBLIC_KEY,
        fingerprint="SHA256:client",
        enabled=False,
    )
    identity_key = identity_keys.create(
        user_id=user.id,
        public_key=SECOND_PUBLIC_KEY,
        private_key_reference="secret://sftp/alice/identity",
        fingerprint="SHA256:service",
        enabled=False,
    )
    session.commit()

    assert inbound_keys.get(inbound_key.id).enabled is False
    assert identity_keys.get(identity_key.id).enabled is False
    assert inbound_keys.list_for_user(user.id) == [inbound_key]
    assert identity_keys.list_for_user(user.id) == [identity_key]


def test_ssh_key_repositories_reject_invalid_public_keys(session: Session) -> None:
    users = UserRepository(session)
    inbound_keys = InboundAuthorizedKeyRepository(session)
    identity_keys = ServiceAccountIdentityKeyRepository(session)
    user = users.create(username="alice")

    with pytest.raises(ValidationError, match="SSH public key"):
        inbound_keys.create(user_id=user.id, public_key="not-a-key", fingerprint="SHA256:client")

    with pytest.raises(ValidationError, match="SSH public key"):
        identity_keys.create(
            user_id=user.id,
            public_key="not-a-key",
            private_key_reference="secret://sftp/alice/identity",
            fingerprint="SHA256:service",
        )


def test_service_account_identity_key_requires_private_key_reference(session: Session) -> None:
    users = UserRepository(session)
    identity_keys = ServiceAccountIdentityKeyRepository(session)
    user = users.create(username="alice")

    with pytest.raises(ValidationError, match="private key reference is required"):
        identity_keys.create(
            user_id=user.id,
            public_key=PUBLIC_KEY,
            private_key_reference="",
            fingerprint="SHA256:service",
        )


def test_ssh_key_duplicate_handling_is_deterministic(session: Session) -> None:
    users = UserRepository(session)
    inbound_keys = InboundAuthorizedKeyRepository(session)
    identity_keys = ServiceAccountIdentityKeyRepository(session)
    user = users.create(username="alice")

    inbound_keys.create(user_id=user.id, public_key=PUBLIC_KEY, fingerprint="SHA256:client")
    identity_keys.create(
        user_id=user.id,
        public_key=PUBLIC_KEY,
        private_key_reference="secret://sftp/alice/identity",
        fingerprint="SHA256:service",
    )

    with pytest.raises(ValueError, match="inbound authorized key already exists"):
        inbound_keys.create(user_id=user.id, public_key=PUBLIC_KEY, fingerprint="SHA256:client")

    with pytest.raises(ValueError, match="service account identity key already exists"):
        identity_keys.create(
            user_id=user.id,
            public_key=PUBLIC_KEY,
            private_key_reference="secret://sftp/alice/identity-2",
            fingerprint="SHA256:service",
        )


def test_initial_metadata_contains_first_backend_entities() -> None:
    assert User.__tablename__ in Base.metadata.tables
    assert Role.__tablename__ in Base.metadata.tables
    assert Folder.__tablename__ in Base.metadata.tables
    assert PermissionGrant.__tablename__ in Base.metadata.tables
    assert Job.__tablename__ in Base.metadata.tables
    assert AuditEvent.__tablename__ in Base.metadata.tables
    assert InboundAuthorizedKey.__tablename__ in Base.metadata.tables
    assert ServiceAccountIdentityKey.__tablename__ in Base.metadata.tables


def test_repositories_do_not_import_linux_modules() -> None:
    import sftp_access_manager.database.repositories.folders as folders
    import sftp_access_manager.database.repositories.permission_grants as permission_grants
    import sftp_access_manager.database.repositories.roles as roles
    import sftp_access_manager.database.repositories.ssh_keys as ssh_keys
    import sftp_access_manager.database.repositories.users as users

    for module in (folders, permission_grants, roles, ssh_keys, users):
        assert "sftp_access_manager.linux" not in module.__dict__
        assert "sftp_access_manager.core" not in module.__dict__
