"""Safe RBAC path-scope helpers."""

from __future__ import annotations

from pathlib import PurePosixPath


class InvalidScopeError(ValueError):
    """Raised when an RBAC path scope is invalid."""


def normalize_path_scope(path: str | PurePosixPath) -> PurePosixPath:
    """Return a normalized absolute administrative path scope.

    This is a pure lexical helper. It does not touch the host filesystem and
    does not resolve symlinks.
    """
    raw_path = str(path)
    if not raw_path:
        raise InvalidScopeError("scope path is required")
    if "\x00" in raw_path:
        raise InvalidScopeError("scope path must not contain NUL bytes")
    if any(ord(character) < 32 for character in raw_path):
        raise InvalidScopeError("scope path must not contain control characters")

    parsed_path = PurePosixPath(raw_path)
    if not parsed_path.is_absolute():
        raise InvalidScopeError("scope path must be absolute")

    normalized_parts: list[str] = []
    for part in parsed_path.parts:
        if part in ("", "/"):
            continue
        if part == ".":
            continue
        if part == "..":
            if not normalized_parts:
                raise InvalidScopeError("scope path must not escape filesystem root")
            normalized_parts.pop()
            continue
        normalized_parts.append(part)

    normalized = PurePosixPath("/", *normalized_parts)
    if normalized != parsed_path:
        raise InvalidScopeError("scope path must already be normalized")
    return normalized


def path_scope_contains(parent_scope: str | PurePosixPath, requested_scope: str | PurePosixPath) -> bool:
    """Return whether ``parent_scope`` contains ``requested_scope`` using path boundaries."""
    parent = normalize_path_scope(parent_scope)
    requested = normalize_path_scope(requested_scope)
    try:
        requested.relative_to(parent)
    except ValueError:
        return False
    return True

