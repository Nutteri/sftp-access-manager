"""Version the four built-in roles. Custom roles and scope assignments are preserved."""
from uuid import uuid4

from alembic import op
import sqlalchemy as sa

revision = "0017_admin_permissions"
down_revision = "0016_onboarding_jobs"
branch_labels = None
depends_on = None

# Frozen snapshot. Do not import evolving runtime definitions here.
V7 = {
    "platform_admin": """
        access_role.assign_member access_role.create access_role.read access_role.remove_member
        access_role.update administrative_role.assign administrative_role.create administrative_role.read
        administrative_role.update audit.read authorized_key.create authorized_key.read
        authorized_key.update drift.read effective_access.read entitlement.manage
        entitlement.read filesystem_access.verify folder.create folder.read
        folder.update grant.create grant.delete grant.disable
        grant.enable grant.read grant.update human.create
        human.lifecycle human.read human.reset_password human.update
        inventory.read job.approve job.create job.read
        job.reapprove principal.create principal.read principal.update
        reconcile_plan.read root.configure service_identity_key.create service_identity_key.read
        service_identity_key.update user.cancel user.change_root user.delete
        user.disable user.enable user.expiry user.suspend
        user.update
    """.split(),
    "read_only_auditor": """
        access_role.read audit.read authorized_key.read drift.read
        effective_access.read entitlement.read folder.read grant.read
        human.read inventory.read job.read principal.read
        reconcile_plan.read service_identity_key.read
    """.split(),
    "approval_operator": """
        access_role.read authorized_key.read effective_access.read entitlement.read
        folder.read grant.read human.read job.approve
        job.read principal.read
    """.split(),
    "access_manager": """
        access_role.assign_member access_role.create access_role.read access_role.remove_member
        access_role.update authorized_key.read drift.read effective_access.read
        entitlement.manage entitlement.read filesystem_access.verify folder.create
        folder.read folder.update grant.create grant.delete
        grant.disable grant.enable grant.read grant.update
        human.create human.lifecycle human.read human.update
        inventory.read job.create job.read principal.create
        principal.read reconcile_plan.read service_identity_key.read user.cancel
        user.delete user.disable user.enable user.expiry
        user.suspend user.update
    """.split(),
}

def upgrade() -> None:
    for name in V7["platform_admin"]:
        op.execute(sa.text(
            "INSERT INTO administrative_permissions (id, name, created_at) "
            "SELECT :id, :name, CURRENT_TIMESTAMP WHERE EXISTS "
            "(SELECT 1 FROM administrative_roles WHERE is_system_role) "
            "AND NOT EXISTS (SELECT 1 FROM administrative_permissions WHERE name=:name)"
        ).bindparams(id=str(uuid4()), name=name))
    for role, permissions in V7.items():
        op.execute(sa.text(
            "DELETE FROM administrative_role_permissions WHERE role_id IN "
            "(SELECT id FROM administrative_roles WHERE name=:role AND is_system_role) "
            "AND permission_id NOT IN (SELECT id FROM administrative_permissions WHERE name IN :allowed)"
        ).bindparams(sa.bindparam("allowed", value=permissions, expanding=True), role=role))
        for name in permissions:
            op.execute(sa.text(
                "INSERT INTO administrative_role_permissions (id, role_id, permission_id, created_at) "
                "SELECT :id, r.id, p.id, CURRENT_TIMESTAMP FROM administrative_roles r "
                "CROSS JOIN administrative_permissions p WHERE r.name=:role AND r.is_system_role "
                "AND p.name=:name AND NOT EXISTS (SELECT 1 FROM administrative_role_permissions rp "
                "WHERE rp.role_id=r.id AND rp.permission_id=p.id)"
            ).bindparams(id=str(uuid4()), role=role, name=name))


def downgrade() -> None:
    # Old clients collapse read and management. Never restore that authority implicitly.
    if op.get_context().as_sql or op.get_bind().scalar(sa.text(
        "SELECT EXISTS(SELECT 1 FROM administrative_roles WHERE is_system_role)"
    )):
        raise RuntimeError("Restore the pre-upgrade RBAC backup before downgrading an installed system")
