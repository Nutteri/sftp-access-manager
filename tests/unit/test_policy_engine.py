"""Unit tests for dry-run policy planning."""

import pytest

from sftp_access_manager.core.models import ActionKind
from sftp_access_manager.core.policy_engine import (
    UserRoleFolderGrant,
    acl_permissions_for_permission,
    linux_group_name_for_role,
    plan_user_role_folder_grant,
)
from sftp_access_manager.errors.validation import ValidationError


def test_plan_user_role_folder_grant_creates_expected_dry_run_actions() -> None:
    plan = plan_user_role_folder_grant(
        UserRoleFolderGrant(
            username="alice",
            role_name="customer_a_upload",
            folder_path="/srv/sftp/customer-a/inbound",
            permission="write",
        )
    )

    assert plan.dry_run is True
    assert [action.kind for action in plan.actions] == [
        ActionKind.CREATE_GROUP,
        ActionKind.CREATE_USER,
        ActionKind.ADD_USER_TO_GROUP,
        ActionKind.ENSURE_DIRECTORY,
        ActionKind.SET_ACL,
    ]
    assert [action.kind.value for action in plan.actions] == [
        "create_group",
        "create_user",
        "add_user_to_group",
        "ensure_directory",
        "set_acl",
    ]
    assert [action.parameters for action in plan.actions] == [
        {"group": "sftp_customer_a_upload"},
        {"username": "alice"},
        {"username": "alice", "group": "sftp_customer_a_upload"},
        {"path": "/srv/sftp/customer-a/inbound"},
        {
            "path": "/srv/sftp/customer-a/inbound",
            "target_type": "group",
            "target": "sftp_customer_a_upload",
            "permissions": "rwx",
            "acl_entry": "group:sftp_customer_a_upload:rwx",
        },
    ]


def test_plan_user_role_folder_grant_can_mark_plan_non_dry_run() -> None:
    plan = plan_user_role_folder_grant(
        UserRoleFolderGrant(
            username="alice",
            role_name="customer_a_upload",
            folder_path="/srv/sftp/customer-a/inbound",
            permission="write",
        ),
        dry_run=False,
    )

    assert plan.dry_run is False


@pytest.mark.parametrize(
    "grant",
    [
        UserRoleFolderGrant(
            username="Alice",
            role_name="customer_a_upload",
            folder_path="/srv/sftp/customer-a/inbound",
            permission="write",
        ),
        UserRoleFolderGrant(
            username="alice",
            role_name="customer.a.upload",
            folder_path="/srv/sftp/customer-a/inbound",
            permission="write",
        ),
        UserRoleFolderGrant(
            username="alice",
            role_name="customer_a_upload",
            folder_path="/etc/customer-a/inbound",
            permission="write",
        ),
        UserRoleFolderGrant(
            username="alice",
            role_name="customer_a_upload",
            folder_path="/srv/sftp/customer-a/inbound",
            permission="delete",
        ),
    ],
)
def test_plan_user_role_folder_grant_rejects_invalid_policy_input(
    grant: UserRoleFolderGrant,
) -> None:
    with pytest.raises(ValidationError):
        plan_user_role_folder_grant(grant)


def test_plan_user_role_folder_grant_honors_custom_managed_root() -> None:
    plan = plan_user_role_folder_grant(
        UserRoleFolderGrant(
            username="alice",
            role_name="customer_a_upload",
            folder_path="/sftp/customer-a/inbound",
            permission="write",
        ),
        managed_root="/sftp",
    )

    assert plan.actions[3].parameters == {"path": "/sftp/customer-a/inbound"}
    assert plan.actions[4].parameters["path"] == "/sftp/customer-a/inbound"


def test_linux_group_name_for_role_prefixes_valid_role_name() -> None:
    assert linux_group_name_for_role("customer_a_upload") == "sftp_customer_a_upload"


@pytest.mark.parametrize(
    ("permission", "acl_permissions"),
    [
        ("read", "r-x"),
        ("write", "rwx"),
        ("manage", "rwx"),
    ],
)
def test_acl_permissions_for_permission_translates_application_permissions(
    permission: str,
    acl_permissions: str,
) -> None:
    assert acl_permissions_for_permission(permission) == acl_permissions
