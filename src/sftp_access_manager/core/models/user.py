"""Managed user domain model."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class User:
    """Desired state for a managed SFTP user."""

    id: str
    username: str
    enabled: bool = True
    sftp_root_folder_id: str | None = None
    sftp_root_path: str | None = None
    role_ids: tuple[str, ...] = field(default_factory=tuple)
    ssh_key_ids: tuple[str, ...] = field(default_factory=tuple)
