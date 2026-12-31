"""Client-side signing for disposable enrollment fixtures. Never send the key to the API."""
from base64 import b64decode, b64encode
from hashlib import sha512
from struct import pack

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa


def signed(key: ed25519.Ed25519PrivateKey | rsa.RSAPrivateKey, challenge: str) -> dict[str, str]:
    def fields(*values: bytes) -> bytes:
        return b"".join(pack(">I", len(value)) + value for value in values)

    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    header = fields(b"sftp-manager-enrollment", b"", b"sha512")
    message = b"SSHSIG" + header + fields(sha512(challenge.encode()).digest())
    if isinstance(key, ed25519.Ed25519PrivateKey):
        signature = fields(b"ssh-ed25519", key.sign(message))
    else:
        signature = fields(b"rsa-sha2-512", key.sign(message, padding.PKCS1v15(), hashes.SHA512()))
    packet = b"SSHSIG" + pack(">I", 1) + fields(b64decode(public.split()[1])) + header + fields(signature)
    return dict(challenge=challenge, signature="-----BEGIN SSH SIGNATURE-----\n"
                + b64encode(packet).decode() + "\n-----END SSH SIGNATURE-----")


def fixture_proof(name: str, challenge: str) -> dict[str, str]:
    from pathlib import Path
    path = Path(name).resolve(strict=True)
    if path.parent != Path.cwd() or path.stat().st_mode & 0o077:
        raise ValueError("Expected a private local test fixture")
    key = serialization.load_ssh_private_key(path.read_bytes(), password=None)
    if not isinstance(key, (ed25519.Ed25519PrivateKey, rsa.RSAPrivateKey)):
        raise ValueError("Unsupported fixture")
    return signed(key, challenge)
