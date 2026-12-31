from base64 import b64decode, b64encode

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
import pytest

from sftp_access_manager.identity.key_proof import challenge, verify
from sftp_access_manager.identity.public_keys import parse_public_key
from validation.enrollment_signature import signed


@pytest.mark.parametrize("algorithm", ["ed", "rsa"])
def test_enrollment_proof(algorithm: str, monkeypatch: pytest.MonkeyPatch) -> None:
    key = ed25519.Ed25519PrivateKey.generate() if algorithm == "ed" else rsa.generate_private_key(65537, 3072)
    public = parse_public_key(key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode())
    context = ("root", "actor", "grant", "target", 2, None, 0, public.fingerprint)
    at = 1800000000
    monkeypatch.setattr("sftp_access_manager.identity.key_proof.time", lambda: at)
    message = challenge("session", context)
    signature = signed(key, message)["signature"]
    verify(public, "session", context, message, signature)
    with pytest.raises(ValueError):
        verify(public, "another", context, message, signature)
    for i in range(len(context)):
        with pytest.raises(ValueError):
            verify(public, "session", context[:i] + ("other",) + context[i+1:], message, signature)
    first, body, last = signature.splitlines()
    raw = b64decode(body)
    for data in (raw[:-1], raw + b"x", raw.replace(b"enrollment", b"unapproved"),
                 raw[:-1] + bytes([raw[-1] ^ 1]), raw.replace(b"sha512", b"sha001")):
        with pytest.raises(ValueError):
            verify(public, "session", context, message, "\n".join((first, b64encode(data).decode(), last)))
    for invalid in ("", "not a signature", "X" * 4097, first + "\n????\n" + last):
        with pytest.raises(ValueError):
            verify(public, "session", context, message, invalid)
    at += 300
    with pytest.raises(ValueError):
        verify(public, "session", context, message, signature)
