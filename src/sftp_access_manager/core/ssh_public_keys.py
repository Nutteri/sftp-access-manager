"""Shared helpers for SSH public key identity handling."""

from __future__ import annotations


def normalize_ssh_public_key_identity(public_key: str) -> str:
    """Return the key type and body, excluding authorized_keys comments."""
    parts = public_key.split()
    if len(parts) < 2:
        return public_key
    return f"{parts[0]} {parts[1]}"
