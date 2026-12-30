"""Managed folder domain model."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath


@dataclass(frozen=True, slots=True)
class Folder:
    """Desired state for a managed SFTP folder."""

    id: str
    path: PurePosixPath
    owner: str
    group: str
    mode: int
    description: str | None = None

