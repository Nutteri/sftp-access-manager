"""Parse exactly one plain OpenSSH public key. Never retain the submitted comment."""
from base64 import b64decode, b64encode
from dataclasses import dataclass
from hashlib import sha256
import re
from typing import Literal

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

Provisioning = Literal["generate", "import", "choice"]
REJECTION = "This public key cannot be enrolled. Please provide a different key."


@dataclass(frozen=True)
class PublicKey:
    public: str
    fingerprint: str
    algorithm: str


def parse_public_key(value: str) -> PublicKey:
    if len(value) > 4096 or len(value.encode()) > 4096:
        raise ValueError(REJECTION)
    match = re.fullmatch(r"[ \t]*(ssh-ed25519|ssh-rsa)[ \t]+([A-Za-z0-9+/]+={0,2})(?:[ \t]+([^\r\n]*))?\r?\n?", value)
    if not match:
        raise ValueError(REJECTION)
    kind, encoded, comment = match.groups()
    if comment and (not comment.isprintable() or "PRIVATE KEY" in comment or
                    re.search(r"(?:^|\s)(?:ssh-|ecdsa-|sk-)", comment)):
        raise ValueError(REJECTION)
    raw = f"{kind} {encoded}".encode()
    try:
        key = serialization.load_ssh_public_key(raw)
        canonical = key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    except (ValueError, TypeError, UnsupportedAlgorithm, OverflowError):
        raise ValueError(REJECTION) from None
    if canonical != raw:
        raise ValueError(REJECTION)
    if isinstance(key, rsa.RSAPublicKey):
        numbers = key.public_numbers()
        if not 3072 <= key.key_size <= 8192 or numbers.e != 65537 or numbers.n % 2 == 0:
            raise ValueError(REJECTION)
        algorithm = f"RSA {key.key_size}"
    elif isinstance(key, ed25519.Ed25519PublicKey):
        if key.public_bytes_raw() in (bytes(32), b"\x01" + bytes(31)):
            raise ValueError(REJECTION)
        algorithm = "Ed25519"
    else:
        raise ValueError(REJECTION)
    digest = sha256(b64decode(encoded, validate=True)).digest()
    return PublicKey(canonical.decode(), "SHA256:" + b64encode(digest).decode().rstrip("="), algorithm)
