"""Version policy edits independently of other end-user changes."""
from alembic import op
import sqlalchemy as sa

revision = "0021_enrollment_revision"
down_revision = "0020_findings"


def upgrade() -> None:
    op.add_column("end_user_roots", sa.Column("policy_revision", sa.Integer(), nullable=False, server_default="1"))


def downgrade() -> None:
    op.drop_column("end_user_roots", "policy_revision")
