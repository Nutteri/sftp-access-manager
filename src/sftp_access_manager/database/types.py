"""Database column type helpers."""

from __future__ import annotations

from sqlalchemy import JSON
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.types import TypeEngine


def json_document_type() -> TypeEngine[object]:
    """Return a JSON document type that uses JSONB on PostgreSQL."""
    return JSON().with_variant(JSONB(), "postgresql")
