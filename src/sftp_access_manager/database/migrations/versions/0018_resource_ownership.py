"""Root-local ownership and independent transfer decisions."""
from alembic import op
import sqlalchemy as sa

revision = "0018_resource_ownership"
down_revision = "0017_admin_permissions"


def upgrade() -> None:
    op.create_table("ownership_teams",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("root_id", sa.String(), sa.ForeignKey("managed_sftp_roots.id"), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.UniqueConstraint("root_id", "name", name="uq_team_name"),
        sa.UniqueConstraint("root_id", "id", name="uq_team_identity"))
    op.create_table("ownership_members",
        sa.Column("root_id", sa.String(), primary_key=True),
        sa.Column("team_id", sa.String(), primary_key=True),
        sa.Column("principal_id", sa.String(), primary_key=True),
        sa.ForeignKeyConstraint(["root_id", "team_id"], ["ownership_teams.root_id", "ownership_teams.id"]),
        sa.ForeignKeyConstraint(["principal_id", "root_id"], ["administrator_roots.principal_id", "administrator_roots.root_id"],
                                ondelete="CASCADE"))
    op.create_table("resource_responsibilities",
        sa.Column("root_id", sa.String(), sa.ForeignKey("managed_sftp_roots.id"), primary_key=True),
        sa.Column("kind", sa.String(), primary_key=True),
        sa.Column("resource_id", sa.String(), primary_key=True),
        sa.Column("team_id", sa.String()),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("requester", sa.String()),
        sa.Column("destination", sa.String()),
        sa.Column("reason", sa.String()),
        sa.ForeignKeyConstraint(["root_id", "team_id"], ["ownership_teams.root_id", "ownership_teams.id"],
                                name="fk_owner_team"),
        sa.ForeignKeyConstraint(["root_id", "destination"], ["ownership_teams.root_id", "ownership_teams.id"],
                                name="fk_pending_team"))


def downgrade() -> None:
    op.drop_table("resource_responsibilities")
    op.drop_table("ownership_members")
    op.drop_table("ownership_teams")
