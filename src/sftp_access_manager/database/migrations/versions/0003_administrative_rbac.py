"""Add administrative RBAC persistence tables.

Revision ID: 0003_administrative_rbac
Revises: 0002_job_action_review_metadata
Create Date: 2026-05-29
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003_administrative_rbac"
down_revision = "0002_job_action_review_metadata"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "principals",
        sa.Column("principal_type", sa.Enum("superuser", "administrative_user", "end_user", native_enum=False), nullable=False),
        sa.Column("username", sa.String(length=255), nullable=False),
        sa.Column("display_name", sa.String(length=255), nullable=True),
        sa.Column("email", sa.String(length=255), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("disabled_at", sa.DateTime(), nullable=True),
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_principals")),
    )
    op.create_index(op.f("ix_principals_username"), "principals", ["username"], unique=True)

    op.create_table(
        "administrative_roles",
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.String(length=1024), nullable=True),
        sa.Column("is_system_role", sa.Boolean(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_administrative_roles")),
    )
    op.create_index(op.f("ix_administrative_roles_name"), "administrative_roles", ["name"], unique=True)

    op.create_table(
        "administrative_permissions",
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.String(length=1024), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("id", sa.String(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_administrative_permissions")),
    )
    op.create_index(
        op.f("ix_administrative_permissions_name"),
        "administrative_permissions",
        ["name"],
        unique=True,
    )

    op.create_table(
        "administrative_scopes",
        sa.Column("scope_type", sa.Enum("managed_root_path", native_enum=False), nullable=False),
        sa.Column("scope_value", sa.String(length=4096), nullable=False),
        sa.Column("description", sa.String(length=1024), nullable=True),
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_administrative_scopes")),
        sa.UniqueConstraint("scope_type", "scope_value", name="uq_administrative_scopes_type_value"),
    )

    op.create_table(
        "administrative_role_permissions",
        sa.Column("role_id", sa.String(), nullable=False),
        sa.Column("permission_id", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("id", sa.String(), nullable=False),
        sa.ForeignKeyConstraint(
            ["permission_id"],
            ["administrative_permissions.id"],
            name=op.f("fk_administrative_role_permissions_permission_id_administrative_permissions"),
        ),
        sa.ForeignKeyConstraint(
            ["role_id"],
            ["administrative_roles.id"],
            name=op.f("fk_administrative_role_permissions_role_id_administrative_roles"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_administrative_role_permissions")),
        sa.UniqueConstraint("role_id", "permission_id", name="uq_administrative_role_permissions_role_permission"),
    )

    op.create_table(
        "administrative_role_assignments",
        sa.Column("principal_id", sa.String(), nullable=False),
        sa.Column("role_id", sa.String(), nullable=False),
        sa.Column("scope_id", sa.String(), nullable=False),
        sa.Column("assigned_by_principal_id", sa.String(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.Column("id", sa.String(), nullable=False),
        sa.ForeignKeyConstraint(
            ["assigned_by_principal_id"],
            ["principals.id"],
            name=op.f("fk_administrative_role_assignments_assigned_by_principal_id_principals"),
        ),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["principals.id"],
            name=op.f("fk_administrative_role_assignments_principal_id_principals"),
        ),
        sa.ForeignKeyConstraint(
            ["role_id"],
            ["administrative_roles.id"],
            name=op.f("fk_administrative_role_assignments_role_id_administrative_roles"),
        ),
        sa.ForeignKeyConstraint(
            ["scope_id"],
            ["administrative_scopes.id"],
            name=op.f("fk_administrative_role_assignments_scope_id_administrative_scopes"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_administrative_role_assignments")),
    )


def downgrade() -> None:
    op.drop_table("administrative_role_assignments")
    op.drop_table("administrative_role_permissions")
    op.drop_table("administrative_scopes")
    op.drop_index(op.f("ix_administrative_permissions_name"), table_name="administrative_permissions")
    op.drop_table("administrative_permissions")
    op.drop_index(op.f("ix_administrative_roles_name"), table_name="administrative_roles")
    op.drop_table("administrative_roles")
    op.drop_index(op.f("ix_principals_username"), table_name="principals")
    op.drop_table("principals")
