"""User-role association table."""

from __future__ import annotations

from sqlalchemy import Column, ForeignKey, Table

from sftp_access_manager.database.base import Base

user_roles = Table(
    "user_roles",
    Base.metadata,
    Column("user_id", ForeignKey("users.id"), primary_key=True),
    Column("role_id", ForeignKey("roles.id"), primary_key=True),
)
