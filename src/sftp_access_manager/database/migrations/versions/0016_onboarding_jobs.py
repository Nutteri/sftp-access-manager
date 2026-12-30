"""Link submitted requests and portal eligibility to a reviewed reconcile job."""
from alembic import op
import sqlalchemy as sa

revision = "0016_onboarding_jobs"
down_revision = "0015_access_requests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table in ("access_requests", "entitlements"):
        with op.batch_alter_table(table) as batch:
            batch.add_column(sa.Column("provisioning_job_id", sa.String(), nullable=True))
            batch.create_foreign_key("fk_" + table + "_provisioning", "jobs", ["provisioning_job_id"], ["id"])
    op.add_column("access_requests", sa.Column("submitted_digest", sa.String(64), nullable=True))


def downgrade() -> None:
    if op.get_context().as_sql or op.get_bind().scalar(sa.text(
        "SELECT EXISTS(SELECT 1 FROM access_requests WHERE provisioning_job_id IS NOT NULL) "
        "OR EXISTS(SELECT 1 FROM entitlements WHERE provisioning_job_id IS NOT NULL)"
    )):
        raise RuntimeError("Cannot discard provisioning links")
    op.drop_column("access_requests", "submitted_digest")
    for table in ("access_requests", "entitlements"):
        with op.batch_alter_table(table) as batch:
            batch.drop_constraint("fk_" + table + "_provisioning", type_="foreignkey")
            batch.drop_column("provisioning_job_id")
