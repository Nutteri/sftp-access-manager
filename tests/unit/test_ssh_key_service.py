"""Unit tests for SSH key management application service."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.application_services import (
    SshKeyDuplicateError,
    SshKeyManagementRepositories,
    SshKeyManagementService,
    SshKeyNotFoundError,
)
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import (
    InboundAuthorizedKeyRepository,
    ServiceAccountIdentityKeyRepository,
    UserRepository,
)

PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEservicekeymaterial1234567890"
SECOND_PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEservicekeymaterialabcdef"


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with session_factory() as session:
        yield session


def service(session: Session) -> SshKeyManagementService:
    """Build SSH key service."""
    return SshKeyManagementService(
        SshKeyManagementRepositories(
            users=UserRepository(session),
            inbound_authorized_keys=InboundAuthorizedKeyRepository(session),
            service_account_identity_keys=ServiceAccountIdentityKeyRepository(session),
        )
    )


def test_service_manages_inbound_authorized_key_lifecycle(session: Session) -> None:
    user = UserRepository(session).create(username="alice")
    key_service = service(session)

    key = key_service.create_inbound_authorized_key(
        user_id=user.id,
        public_key=PUBLIC_KEY,
        fingerprint="SHA256:client",
        label="Alice laptop",
    )

    assert key_service.get_inbound_authorized_key(user_id=user.id, key_id=key.id) == key
    assert key_service.list_inbound_authorized_keys(user_id=user.id) == [key]

    disabled = key_service.set_inbound_authorized_key_enabled(user_id=user.id, key_id=key.id, enabled=False)
    assert disabled.enabled is False
    assert key_service.list_inbound_authorized_keys(user_id=user.id) == [key]

    enabled = key_service.set_inbound_authorized_key_enabled(user_id=user.id, key_id=key.id, enabled=True)
    assert enabled.enabled is True


def test_service_manages_service_account_identity_key_lifecycle(session: Session) -> None:
    user = UserRepository(session).create(username="svc_sftp")
    key_service = service(session)

    key = key_service.create_service_account_identity_key(
        user_id=user.id,
        public_key=PUBLIC_KEY,
        private_key_reference="secret://sftp/svc_sftp/identity",
        fingerprint="SHA256:service",
        label="Service identity",
        algorithm="ssh-ed25519",
    )

    assert key_service.get_service_account_identity_key(user_id=user.id, key_id=key.id) == key
    assert key_service.list_service_account_identity_keys(user_id=user.id) == [key]
    assert key.private_key_reference == "secret://sftp/svc_sftp/identity"

    disabled = key_service.set_service_account_identity_key_enabled(user_id=user.id, key_id=key.id, enabled=False)
    assert disabled.enabled is False


def test_service_rejects_missing_user_and_duplicate_keys(session: Session) -> None:
    user = UserRepository(session).create(username="alice")
    key_service = service(session)
    key_service.create_inbound_authorized_key(user_id=user.id, public_key=PUBLIC_KEY, fingerprint="SHA256:client")

    with pytest.raises(SshKeyNotFoundError, match="user not found"):
        key_service.create_inbound_authorized_key(
            user_id="missing",
            public_key=SECOND_PUBLIC_KEY,
            fingerprint="SHA256:client2",
        )

    with pytest.raises(SshKeyDuplicateError, match="already exists"):
        key_service.create_inbound_authorized_key(user_id=user.id, public_key=PUBLIC_KEY, fingerprint="SHA256:client")
