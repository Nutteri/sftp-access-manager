"""Never backfill trust from a mutable pathname."""
from alembic import op
import sqlalchemy as sa

revision = "0023_directory_identity"
down_revision = "0022_key_provisioning"


def upgrade() -> None:
    op.add_column("folders", sa.Column("directory_uncertain", sa.Boolean(), nullable=False, server_default=sa.false()))
    for name in ("directory_identity", "directory_creator"):
        op.add_column("folders", sa.Column(name, sa.String(64), nullable=True))


def downgrade() -> None:
    op.drop_column("folders", "directory_uncertain")
    op.drop_column("folders", "directory_creator")
    op.drop_column("folders", "directory_identity")
