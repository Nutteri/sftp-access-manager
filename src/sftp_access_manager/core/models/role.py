"""Role domain model."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Role:
    """Application role mapped to a Linux group."""

    id: str
    name: str
    linux_group: str
    description: str | None = None
    user_ids: tuple[str, ...] = field(default_factory=tuple)

