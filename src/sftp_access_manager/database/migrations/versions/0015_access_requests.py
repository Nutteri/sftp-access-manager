"""Root-bound onboarding drafts and end-user enrollment policy."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0015_access_requests"
down_revision = "0014_folder_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    document = sa.JSON().with_variant(JSONB(), "postgresql")
    op.add_column("end_user_roots", sa.Column("enrollment_policy", sa.String(16), nullable=False,
                                               server_default="manual"))
    op.create_table("access_requests",
                    sa.Column("id", sa.String(), primary_key=True),
                    sa.Column("root_id", sa.String(), sa.ForeignKey("managed_sftp_roots.id"), nullable=False, index=True),
                    sa.Column("requester_id", sa.String(), sa.ForeignKey("principals.id"), nullable=False),
                    sa.Column("client_ref", sa.String(100)),
                    sa.Column("version", sa.Integer(), nullable=False),
                    sa.Column("status", sa.String(16), nullable=False),
                    sa.Column("intent", document, nullable=False),
                    sa.Column("created_at", sa.DateTime(), nullable=False),
                    sa.Column("updated_at", sa.DateTime(), nullable=False),
                    sa.UniqueConstraint("root_id", "requester_id", "client_ref"))
    op.create_table("onboarding_defaults",
                    sa.Column("root_id", sa.String(), sa.ForeignKey("managed_sftp_roots.id"), primary_key=True),
                    sa.Column("settings", document, nullable=False),
                    sa.Column("version", sa.Integer(), nullable=False))


def downgrade() -> None:
    if op.get_context().as_sql or op.get_bind().scalar(sa.text(
        "SELECT EXISTS(SELECT 1 FROM access_requests) OR EXISTS(SELECT 1 FROM onboarding_defaults) "
        "OR EXISTS(SELECT 1 FROM end_user_roots WHERE enrollment_policy <> 'manual')"
    )):
        raise RuntimeError("Cannot discard requests or enrollment policy")
    op.drop_table("onboarding_defaults")
    op.drop_table("access_requests")
    op.drop_column("end_user_roots", "enrollment_policy")
