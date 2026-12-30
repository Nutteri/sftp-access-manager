"""Tests for administrative RBAC permission constants."""

from sftp_access_manager.rbac import permissions


def test_known_permissions_include_initial_approval_and_read_only_permissions() -> None:
    assert {
        permissions.JOB_READ,
        permissions.JOB_APPROVE,
        permissions.JOB_REAPPROVE,
        permissions.INVENTORY_READ,
        permissions.DRIFT_READ,
        permissions.RECONCILE_PLAN_READ,
        permissions.EFFECTIVE_ACCESS_READ,
        permissions.AUDIT_READ,
    }.issubset(permissions.KNOWN_PERMISSIONS)


def test_known_permissions_include_later_desired_state_permissions() -> None:
    assert {
        permissions.PRINCIPAL_READ,
        permissions.PRINCIPAL_CREATE,
        permissions.PRINCIPAL_UPDATE,
        permissions.ADMINISTRATIVE_ROLE_READ,
        permissions.ADMINISTRATIVE_ROLE_CREATE,
        permissions.ADMINISTRATIVE_ROLE_UPDATE,
        permissions.ADMINISTRATIVE_ROLE_ASSIGN,
        permissions.ACCESS_ROLE_READ,
        permissions.ACCESS_ROLE_CREATE,
        permissions.ACCESS_ROLE_UPDATE,
        permissions.ACCESS_ROLE_ASSIGN_MEMBER,
        permissions.ACCESS_ROLE_REMOVE_MEMBER,
        permissions.FOLDER_READ,
        permissions.FOLDER_CREATE,
        permissions.FOLDER_UPDATE,
        permissions.GRANT_READ,
        permissions.GRANT_CREATE,
        permissions.GRANT_UPDATE,
        permissions.GRANT_DISABLE,
        permissions.AUTHORIZED_KEY_READ,
        permissions.AUTHORIZED_KEY_CREATE,
        permissions.AUTHORIZED_KEY_UPDATE,
        permissions.SERVICE_IDENTITY_KEY_READ,
        permissions.SERVICE_IDENTITY_KEY_CREATE,
        permissions.SERVICE_IDENTITY_KEY_UPDATE,
        permissions.JOB_CREATE,
    }.issubset(permissions.KNOWN_PERMISSIONS)


def test_known_permissions_are_unique_strings() -> None:
    assert all(isinstance(permission, str) for permission in permissions.KNOWN_PERMISSIONS)
    assert len(permissions.KNOWN_PERMISSIONS) == len(set(permissions.KNOWN_PERMISSIONS))
