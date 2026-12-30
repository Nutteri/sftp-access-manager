"""Generate passphrase-free OpenSSH files and bind their sealed envelopes to the recipient."""
from base64 import b64decode, b64encode
from dataclasses import dataclass, field
from hashlib import sha256
from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sftp_access_manager.config.settings import Settings


class KeyStorageError(RuntimeError):
    """Fail closed if secure pickup is unavailable."""


@dataclass(frozen=True)
class KeyPair:
    public: str
    fingerprint: str
    private_file: bytes = field(repr=False)


def generate() -> KeyPair:
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public = private.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                serialization.PublicFormat.OpenSSH)
    fingerprint = b64encode(sha256(b64decode(public.split()[1])).digest()).decode().rstrip("=")
    protected = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                      serialization.NoEncryption())
    return KeyPair(public.decode(), "SHA256:" + fingerprint, protected)


def cipher(settings: Settings) -> AESGCM:
    if settings.portal_wrapping_key:
        try:
            secret = b64decode(settings.portal_wrapping_key.get_secret_value(), validate=True)
            if len(secret) == 32:
                return AESGCM(secret)
        except ValueError:
            pass
    raise KeyStorageError("Portal wrapping key unavailable")


def seal(box: AESGCM, contents: bytes, binding: bytes) -> bytes:
    nonce = token_bytes(12)
    return nonce + box.encrypt(nonce, contents, binding)


def unseal(box: AESGCM, envelope: bytes, binding: bytes) -> bytes:
    try:
        return box.decrypt(envelope[:12], envelope[12:], binding)
    except (ValueError, InvalidTag) as exc:
        raise KeyStorageError("Unable to authenticate sealed credential") from exc
