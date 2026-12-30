"""Unit tests for SSH key API boundary schemas."""

from __future__ import annotations

from sftp_access_manager.schemas.ssh_key import (
    InboundAuthorizedKeyResponse,
    ServiceAccountIdentityKeyCreate,
    ServiceAccountIdentityKeyResponse,
    SshKeyPurpose,
)


def test_ssh_key_schemas_are_exposed_for_future_api_boundaries() -> None:
    from sftp_access_manager.api import schemas as api_schemas

    assert api_schemas.InboundAuthorizedKeyResponse is InboundAuthorizedKeyResponse
    assert api_schemas.ServiceAccountIdentityKeyResponse is ServiceAccountIdentityKeyResponse


def test_inbound_authorized_key_response_is_distinct_from_service_identity_key() -> None:
    response = InboundAuthorizedKeyResponse(
        id="key-1",
        user_id="account-1",
        public_key="ssh-ed25519 AAAAclient",
        fingerprint="SHA256:client",
        enabled=True,
    )

    assert response.purpose is SshKeyPurpose.INBOUND_AUTHORIZED_KEY
    assert "private_key" not in response.model_dump()
    assert "private_key_reference" not in response.model_dump()


def test_service_account_identity_key_response_exposes_public_key_and_reference_only() -> None:
    response = ServiceAccountIdentityKeyResponse(
        id="key-2",
        user_id="account-1",
        public_key="ssh-ed25519 AAAAserver",
        private_key_reference="secret://sftp/account-1/identity",
        fingerprint="SHA256:service",
        enabled=True,
    )

    data = response.model_dump()
    assert response.purpose is SshKeyPurpose.SERVICE_ACCOUNT_IDENTITY_KEY
    assert data["public_key"] == "ssh-ed25519 AAAAserver"
    assert data["private_key_reference"] == "secret://sftp/account-1/identity"
    assert "private_key" not in data
    assert "private_key_material" not in data


def test_service_account_identity_key_create_uses_reference_not_raw_private_key() -> None:
    fields = ServiceAccountIdentityKeyCreate.model_fields

    assert "private_key_reference" in fields
    assert "private_key" not in fields
    assert "private_key_material" not in fields
