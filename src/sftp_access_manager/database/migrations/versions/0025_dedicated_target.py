"""Reserve each target until explicit retirement, including disabled assignments."""
from alembic import op
import sqlalchemy as sa

revision = "0025_dedicated_target"
down_revision = "0024_login_protection"
branch_labels = None
depends_on = None


def _index(name: str, columns: list[str]) -> None:
    active = sa.text("deleted_at IS NULL")
    op.create_index(name, "entitlements", columns, unique=True,
                    sqlite_where=active, postgresql_where=active)


def upgrade() -> None:
    # Conflicting assignments stop the upgrade. Never choose an owner implicitly.
    _index("uq_dedicated_target", ["target_id"])
    op.drop_index("uq_live_entitlement", table_name="entitlements")


def downgrade() -> None:
    _index("uq_live_entitlement", ["principal_id", "target_id"])
    op.drop_index("uq_dedicated_target", table_name="entitlements")
