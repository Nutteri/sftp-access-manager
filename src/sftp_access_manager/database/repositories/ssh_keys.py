"""SSH key repositories."""

from __future__ import annotations

import re
from base64 import b64decode
from hashlib import sha256
from sqlalchemy.exc import IntegrityError
from sftp_access_manager.database.models.ssh_key import KeyReservation

from sqlalchemy import select

from sftp_access_manager.database.models import InboundAuthorizedKey, ServiceAccountIdentityKey
from sftp_access_manager.database.repositories.base import Repository
from sftp_access_manager.errors.validation import ValidationError

_SSH_PUBLIC_KEY_PATTERN = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521))\s+[A-Za-z0-9+/]+={0,3}(?:\s+.*)?$"
)


class InboundAuthorizedKeyRepository(Repository):
    """CRUD operations for inbound authorized keys."""

    def create(
        self,
        *,
        user_id: str,
        public_key: str,
        fingerprint: str,
        label: str | None = None,
        enabled: bool = True,
        entitlement_id: str | None = None,
    ) -> InboundAuthorizedKey:
        validated_public_key = validate_ssh_public_key(public_key)
        validated_fingerprint = validate_required_text(fingerprint, field_name="fingerprint")
        if self.get_by_user_and_public_key(user_id, validated_public_key) is not None:
            raise ValueError("inbound authorized key already exists for user")
        if not entitlement_id and self.session.info.get("root_id"):
            raise ValueError("Enroll keys through the assigned end user")
        if entitlement_id:
            from sftp_access_manager.database.models import Entitlement
            grant = self.session.get(Entitlement, entitlement_id, with_for_update=True)
            if not grant or grant.target_id != user_id or not grant.effective:
                raise ValueError("Invalid entitlement for this account")
        for other in self.list_for_user(user_id):
            if (other.entitlement_id or entitlement_id) and other.public_key.split()[:2] == validated_public_key.split()[:2]:
                raise ValueError("Individual keys cannot be shared")
        # Derive identity from wire bytes, never from a caller's fingerprint or comment.
        encoded = validated_public_key.split()[1]
        try:
            blob = b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
        except ValueError:
            raise ValidationError("Invalid public key encoding") from None
        try:
            with self.session.begin_nested():
                self.session.execute(KeyReservation.__table__.insert().values(digest=sha256(blob).digest()))
        except IntegrityError:
            raise ValueError("This public key cannot be enrolled. Please provide a different key.") from None
        key = InboundAuthorizedKey(
            entitlement_id=entitlement_id,
            user_id=user_id,
            public_key=validated_public_key,
            fingerprint=validated_fingerprint,
            label=label,
            enabled=enabled,
        )
        self.session.add(key)
        self.session.flush()
        return key

    def get(self, key_id: str) -> InboundAuthorizedKey | None:
        return self.session.get(InboundAuthorizedKey, key_id)

    def get_by_user_and_public_key(self, user_id: str, public_key: str) -> InboundAuthorizedKey | None:
        statement = select(InboundAuthorizedKey).where(
            InboundAuthorizedKey.user_id == user_id,
            InboundAuthorizedKey.public_key == public_key,
        )
        return self.session.scalars(statement).one_or_none()

    def list_for_user(self, user_id: str) -> list[InboundAuthorizedKey]:
        statement = select(InboundAuthorizedKey).where(InboundAuthorizedKey.user_id == user_id).order_by(
            InboundAuthorizedKey.created_at,
            InboundAuthorizedKey.id,
        )
        return list(self.session.scalars(statement))

    def list(self) -> list[InboundAuthorizedKey]:
        statement = select(InboundAuthorizedKey).order_by(InboundAuthorizedKey.created_at, InboundAuthorizedKey.id)
        return list(self.session.scalars(statement))

    def update(
        self,
        key: InboundAuthorizedKey,
        *,
        label: str | None = None,
        enabled: bool | None = None,
    ) -> InboundAuthorizedKey:
        if enabled and key.entitlement_id:
            raise ValueError("Individual credentials cannot be reactivated")
        if label is not None:
            key.label = label
        if enabled is not None:
            key.enabled = enabled
        self.session.flush()
        return key

    def delete(self, key: InboundAuthorizedKey) -> None:
        self.session.delete(key)
        self.session.flush()


class ServiceAccountIdentityKeyRepository(Repository):
    """CRUD operations for service account identity keys."""

    def create(
        self,
        *,
        user_id: str,
        public_key: str,
        private_key_reference: str,
        fingerprint: str,
        label: str | None = None,
        algorithm: str | None = None,
        enabled: bool = True,
    ) -> ServiceAccountIdentityKey:
        validated_public_key = validate_ssh_public_key(public_key)
        validated_private_key_reference = validate_required_text(
            private_key_reference,
            field_name="private key reference",
        )
        validated_fingerprint = validate_required_text(fingerprint, field_name="fingerprint")
        if self.get_by_user_and_public_key(user_id, validated_public_key) is not None:
            raise ValueError("service account identity key already exists for user")
        key = ServiceAccountIdentityKey(
            user_id=user_id,
            public_key=validated_public_key,
            private_key_reference=validated_private_key_reference,
            fingerprint=validated_fingerprint,
            label=label,
            algorithm=algorithm,
            enabled=enabled,
        )
        self.session.add(key)
        self.session.flush()
        return key

    def get(self, key_id: str) -> ServiceAccountIdentityKey | None:
        return self.session.get(ServiceAccountIdentityKey, key_id)

    def get_by_user_and_public_key(self, user_id: str, public_key: str) -> ServiceAccountIdentityKey | None:
        statement = select(ServiceAccountIdentityKey).where(
            ServiceAccountIdentityKey.user_id == user_id,
            ServiceAccountIdentityKey.public_key == public_key,
        )
        return self.session.scalars(statement).one_or_none()

    def list_for_user(self, user_id: str) -> list[ServiceAccountIdentityKey]:
        statement = select(ServiceAccountIdentityKey).where(ServiceAccountIdentityKey.user_id == user_id).order_by(
            ServiceAccountIdentityKey.created_at,
            ServiceAccountIdentityKey.id,
        )
        return list(self.session.scalars(statement))

    def list(self) -> list[ServiceAccountIdentityKey]:
        statement = select(ServiceAccountIdentityKey).order_by(
            ServiceAccountIdentityKey.created_at,
            ServiceAccountIdentityKey.id,
        )
        return list(self.session.scalars(statement))

    def update(
        self,
        key: ServiceAccountIdentityKey,
        *,
        label: str | None = None,
        enabled: bool | None = None,
    ) -> ServiceAccountIdentityKey:
        if label is not None:
            key.label = label
        if enabled is not None:
            key.enabled = enabled
        self.session.flush()
        return key

    def delete(self, key: ServiceAccountIdentityKey) -> None:
        self.session.delete(key)
        self.session.flush()


def validate_ssh_public_key(public_key: str) -> str:
    """Validate and return an SSH public key string."""
    if not isinstance(public_key, str):
        raise ValidationError("public key must be a string")
    if not public_key:
        raise ValidationError("public key is required")
    if public_key != public_key.strip():
        raise ValidationError("public key must not contain leading or trailing whitespace")
    if "\x00" in public_key or any(ord(character) < 32 for character in public_key):
        raise ValidationError("public key must not contain control characters")
    if not _SSH_PUBLIC_KEY_PATTERN.fullmatch(public_key):
        raise ValidationError("public key must be an SSH public key")
    return public_key


def validate_required_text(value: str, *, field_name: str) -> str:
    """Validate a required non-empty text field."""
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string")
    if not value:
        raise ValidationError(f"{field_name} is required")
    if value != value.strip():
        raise ValidationError(f"{field_name} must not contain leading or trailing whitespace")
    if "\x00" in value or any(ord(character) < 32 for character in value):
        raise ValidationError(f"{field_name} must not contain control characters")
    return value
