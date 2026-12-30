"""Persist distinct drift occurrences and append-only evidence."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0020_findings"
down_revision = "0019_health"


def upgrade() -> None:
    document = sa.JSON().with_variant(JSONB(), "postgresql")
    op.create_table("findings",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("root_id", sa.String(), sa.ForeignKey("managed_sftp_roots.id"), nullable=False),
        sa.Column("identity", sa.String(), nullable=False),
        sa.Column("active_key", sa.String()),
        sa.Column("previous_id", sa.String()),
        sa.Column("rule", sa.String(), nullable=False),
        sa.Column("severity", sa.String(), nullable=False),
        sa.Column("state", sa.String(), nullable=False),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("verified_at", sa.DateTime()),
        sa.Column("resolved_at", sa.DateTime()),
        sa.Column("comparison", document, nullable=False),
        sa.Column("requester_id", sa.String()),
        sa.Column("expires_at", sa.DateTime()),
        sa.Column("reason", sa.String()),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.UniqueConstraint("root_id", "active_key", name="uq_active_finding"),
        sa.UniqueConstraint("root_id", "id", name="uq_finding_identity"),
        sa.ForeignKeyConstraint(["root_id", "previous_id"], ["findings.root_id", "findings.id"],
                                name="fk_finding_previous"))
    op.create_table("finding_events",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("root_id", sa.String(), nullable=False),
        sa.Column("finding_id", sa.String(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("at", sa.DateTime(), nullable=False),
        sa.Column("actor_id", sa.String()),
        sa.Column("actor", sa.String(), nullable=False),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("state", sa.String(), nullable=False),
        sa.Column("details", document, nullable=False),
        sa.ForeignKeyConstraint(["root_id", "finding_id"], ["findings.root_id", "findings.id"]),
        sa.UniqueConstraint("finding_id", "version", name="uq_finding_event_version"))


def downgrade() -> None:
    op.drop_table("finding_events")
    op.drop_table("findings")
