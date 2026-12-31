"""Short-lived portal enrollment challenges and the OpenSSH SSHSIG v1 envelope."""
from base64 import b64decode
from hashlib import sha256, sha512
import hmac
import json
import re
from time import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

from sftp_access_manager.identity.public_keys import PublicKey, REJECTION

NAMESPACE = b"sftp-manager-enrollment"
LIFETIME = 300


def challenge(session: str, context: tuple[str | int | None, ...], issued: int | None = None) -> str:
    timestamp = int(time()) if issued is None else issued
    message = json.dumps(["sftp-manager-enrollment-v1", timestamp, *context], separators=(",", ":")).encode()
    return f"sftp-enroll-v1.{timestamp}.{hmac.digest(session.encode(), message, 'sha256').hex()}"


def _field(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _read(data: bytes) -> tuple[bytes, bytes]:
    if len(data) < 4:
        raise ValueError(REJECTION)
    end = int.from_bytes(data[:4], "big") + 4
    if end > len(data):
        raise ValueError(REJECTION)
    return data[4:end], data[end:]


def verify(key: PublicKey, session: str, context: tuple[str | int | None, ...],
           message: str, signature: str) -> None:
    """Check context before signature verification. The unique reservation consumes successful proofs."""
    match = re.fullmatch(r"sftp-enroll-v1\.([0-9]{10})\.[0-9a-f]{64}", message)
    if not match or not 0 <= int(time()) - int(match[1]) < LIFETIME or not hmac.compare_digest(
            message, challenge(session, context, int(match[1]))):
        raise ValueError(REJECTION)
    lines = signature.strip().splitlines()
    if (len(signature) > 4096 or len(lines) < 3 or lines[0] != "-----BEGIN SSH SIGNATURE-----"
            or lines[-1] != "-----END SSH SIGNATURE-----"):
        raise ValueError(REJECTION)
    blob = b64decode("".join(lines[1:-1]), validate=True)
    if not blob.startswith(b"SSHSIG\x00\x00\x00\x01"):
        raise ValueError(REJECTION)
    raw, rest = _read(blob[10:])
    namespace, rest = _read(rest)
    reserved, rest = _read(rest)
    digest, rest = _read(rest)
    encoded, extra = _read(rest)
    algorithm, rest = _read(encoded)
    value, trailing = _read(rest)
    if (extra or trailing or namespace != NAMESPACE or reserved or digest not in (b"sha256", b"sha512")
            or raw != b64decode(key.public.split()[1], validate=True)):
        raise ValueError(REJECTION)
    hashed = (sha512 if digest == b"sha512" else sha256)(message.encode()).digest()
    signed = b"SSHSIG" + _field(namespace) + _field(reserved) + _field(digest) + _field(hashed)
    public = serialization.load_ssh_public_key(key.public.encode())
    try:
        if isinstance(public, ed25519.Ed25519PublicKey) and algorithm == b"ssh-ed25519":
            public.verify(value, signed)
        elif isinstance(public, rsa.RSAPublicKey) and algorithm in (b"rsa-sha2-256", b"rsa-sha2-512"):
            public.verify(value, signed, padding.PKCS1v15(),
                          hashes.SHA512() if algorithm == b"rsa-sha2-512" else hashes.SHA256())
        else:
            raise ValueError(REJECTION)
    except InvalidSignature:
        raise ValueError(REJECTION) from None
