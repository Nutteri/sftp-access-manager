from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
import pytest

from sftp_access_manager.identity.public_keys import parse_public_key


def test_key_parser() -> None:
    raw = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    key = parse_public_key(raw)
    assert key.algorithm == "Ed25519"
    assert key == parse_public_key("  " + raw.replace(" ", "\t") + " Alice workstation\r\n")
    for value in ("", "ssh-rsa AAAA", "ssh-dss AAAA", "restrict " + raw, raw + "\n" + raw,
                  raw + " " + raw, raw + "\x00", raw + " " * 4097, raw.replace("ed25519", "rsa"),
                  raw.replace("ed25519", "ed25519-cert-v01@openssh.com"),
                  "-----BEGIN OPENSSH PRIVATE KEY-----", raw + " -----BEGIN PRIVATE KEY-----"):
        with pytest.raises(ValueError):
            parse_public_key(value)


def test_rsa_strength() -> None:
    for size in (2048, 3072):
        public = rsa.generate_private_key(public_exponent=65537, key_size=size).public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        if size == 2048:
            with pytest.raises(ValueError):
                parse_public_key(public)
        else:
            assert parse_public_key(public).algorithm == "RSA 3072"
