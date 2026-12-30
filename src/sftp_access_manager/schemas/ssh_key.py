"""SSH key API boundary schemas."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class SshKeyPurpose(StrEnum):
    """Supported SSH key categories."""

    INBOUND_AUTHORIZED_KEY = "inbound_authorized_key"
    SERVICE_ACCOUNT_IDENTITY_KEY = "service_account_identity_key"


class InboundAuthorizedKeyCreate(BaseModel):
    """Client/user public key allowed to access a managed SFTP account."""

    public_key: str
    fingerprint: str
    label: str | None = None
    enabled: bool = True


class InboundAuthorizedKeyResponse(BaseModel):
    """Inbound authorized key response safe for API/frontend use."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    purpose: SshKeyPurpose = SshKeyPurpose.INBOUND_AUTHORIZED_KEY
    entitlement_id: str | None = None
    user_id: str
    public_key: str
    fingerprint: str
    label: str | None = None
    enabled: bool
    created_at: datetime | None = None


class ServiceAccountIdentityKeyCreate(BaseModel):
    """Register a server-side SSH identity for a managed SFTP service account.

    Key generation is intentionally out of scope. Private key material is represented
    only by an external reference, path, or secret reference.
    """

    public_key: str
    fingerprint: str
    private_key_reference: str = Field(
        description="Reference, filesystem path, or secret identifier for private key material; not raw key material."
    )
    label: str | None = None
    algorithm: str | None = None
    enabled: bool = True


class SshKeyStatusUpdate(BaseModel):
    """Enable or disable a stored SSH key."""

    enabled: bool


class ServiceAccountIdentityKeyResponse(BaseModel):
    """Service account identity key response safe for API/frontend use.

    Includes the public key and a non-secret reference to its private key.
    """

    model_config = ConfigDict(from_attributes=True)

    id: str
    purpose: SshKeyPurpose = SshKeyPurpose.SERVICE_ACCOUNT_IDENTITY_KEY
    user_id: str
    public_key: str
    private_key_reference: str
    fingerprint: str
    label: str | None = None
    algorithm: str | None = None
    enabled: bool
    created_at: datetime | None = None
