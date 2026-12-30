"""Add persisted job action review metadata.

Revision ID: 0002_job_action_review_metadata
Revises: 0001_initial
Create Date: 2026-05-29
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_job_action_review_metadata"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("job_actions", sa.Column("resource_type", sa.String(length=64), nullable=True))
    op.add_column("job_actions", sa.Column("resource_scope", sa.String(length=4096), nullable=True))
    op.add_column("job_actions", sa.Column("resource_id", sa.String(length=255), nullable=True))
    op.add_column("job_actions", sa.Column("managed_root", sa.String(length=4096), nullable=True))


def downgrade() -> None:
    op.drop_column("job_actions", "managed_root")
    op.drop_column("job_actions", "resource_id")
    op.drop_column("job_actions", "resource_scope")
    op.drop_column("job_actions", "resource_type")
