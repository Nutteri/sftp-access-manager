"""Unit tests for desired-state effective access."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.effective_access import EffectiveAccessRepositories, EffectiveAccessService
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.repositories import (
    FolderRepository,
    PermissionGrantRepository,
    RoleRepository,
    UserRepository,
)


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with session_factory() as session:
        yield session


def create_role_based_access(session: Session) -> tuple[str, str]:
    """Create alice -> customer_a_upload -> write folder grant."""
    users = UserRepository(session)
    roles = RoleRepository(session)
    folders = FolderRepository(session)
    permissions = PermissionGrantRepository(session)

    alice = users.create(username="alice")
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
    return alice.id, folder.id


def effective_access_service(session: Session) -> EffectiveAccessService:
    """Build service with repository dependencies."""
    return EffectiveAccessService(
        EffectiveAccessRepositories(
            users=UserRepository(session),
            roles=RoleRepository(session),
            folders=FolderRepository(session),
            permission_grants=PermissionGrantRepository(session),
        )
    )


def test_expiration_day_excludes_access_without_losing_grants(session: Session) -> None:
    user_id, folder_id = create_role_based_access(session)
    user = UserRepository(session).get(user_id)
    assert user is not None
    service = effective_access_service(session)
    today = datetime.now(UTC).date()
    user.expires_on = today
    assert service.folders_for_user(user_id) == []
    assert service.users_for_folder(folder_id) == []
    assert user.enabled and user.roles
    user.expires_on = today + timedelta(days=1)
    assert service.folders_for_user(user_id)[0].permission == "write"


def test_folders_for_user_returns_role_based_access(session: Session) -> None:
    user_id, _ = create_role_based_access(session)

    access = effective_access_service(session).folders_for_user(user_id)

    assert len(access) == 1
    assert access[0].path == "/sftp/customer-a/inbound"
    assert access[0].permission == "write"
    assert access[0].roles == ("customer_a_upload",)
    assert access[0].explanations == (
        "alice has write access to /sftp/customer-a/inbound because "
        "alice has role customer_a_upload and role customer_a_upload has "
        "write grant on that folder",
    )


def test_users_for_folder_returns_role_based_access(session: Session) -> None:
    _, folder_id = create_role_based_access(session)

    access = effective_access_service(session).users_for_folder(folder_id)

    assert len(access) == 1
    assert access[0].username == "alice"
    assert access[0].permission == "write"
    assert access[0].roles == ("customer_a_upload",)


def test_explain_user_folder_returns_direct_role_based_reason(session: Session) -> None:
    user_id, folder_id = create_role_based_access(session)

    explanation = effective_access_service(session).explain_user_folder(user_id, folder_id)

    assert explanation is not None
    assert explanation.has_access is True
    assert explanation.username == "alice"
    assert explanation.path == "/sftp/customer-a/inbound"
    assert explanation.permission == "write"
    assert explanation.roles == ("customer_a_upload",)
    assert explanation.message == (
        "alice has write access to /sftp/customer-a/inbound because "
        "alice has role customer_a_upload and role customer_a_upload has "
        "write grant on that folder"
    )


def test_explain_user_folder_returns_no_access_reason(session: Session) -> None:
    users = UserRepository(session)
    folders = FolderRepository(session)
    alice = users.create(username="alice")
    folder = folders.create(
        path="/sftp/customer-a/inbound",
        owner="alice",
        group="sftp_customer_a_upload",
        mode=0o770,
    )
    session.commit()

    explanation = effective_access_service(session).explain_user_folder(alice.id, folder.id)

    assert explanation is not None
    assert explanation.has_access is False
    assert explanation.permission is None
    assert explanation.message == "alice has no role grant on /sftp/customer-a/inbound"


def test_legacy_manage_is_write(session: Session) -> None:
    from sftp_access_manager.core.effective_access import highest_permission

    user_id, folder_id = create_role_based_access(session)
    repo = PermissionGrantRepository(session)
    grant, = repo.list()
    repo.update(grant, permission="manage")
    session.commit()
    result = effective_access_service(session).explain_user_folder(user_id, folder_id)
    assert result and result.permission == "write"
    assert grant.permission.value == "manage"
    assert highest_permission(["manage", "write"]) == highest_permission(["write", "manage"]) == "write"


def test_legacy_manage_rejected_for_new_permissions() -> None:
    from pydantic import ValidationError
    from sftp_access_manager.api.schemas import GrantPreviewRequest, GrantUpdateRequest, PermissionGrantCreateRequest

    with pytest.raises(ValidationError):
        PermissionGrantCreateRequest.model_validate(dict(role_id="r", folder_id="f", permission="manage"))
    with pytest.raises(ValidationError):
        GrantPreviewRequest.model_validate(dict(operation="update", permission="manage"))
    with pytest.raises(ValidationError):
        GrantUpdateRequest.model_validate(dict(reason="test", preview_token="a"*64, permission="manage"))
