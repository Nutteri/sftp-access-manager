"""Permission grant repository."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select

from sftp_access_manager.database.models import DbPermission, Folder, PermissionGrant, Role
from sftp_access_manager.database.repositories.base import Repository


class PermissionGrantRepository(Repository):
    """CRUD operations for role-folder permissions."""

    def create(
        self,
        *,
        role: Role,
        folder: Folder,
        permission: DbPermission | str,
        recursive: bool = False,
    ) -> PermissionGrant:
        grant = PermissionGrant(
            role=role,
            folder=folder,
            permission=permission if isinstance(permission, DbPermission) else DbPermission(permission),
            recursive=recursive,
        )
        self.session.add(grant)
        self.session.flush()
        return grant

    def get(self, grant_id: str) -> PermissionGrant | None:
        return self.session.get(PermissionGrant, grant_id)

    def lock_pair(self, role_id: str, folder_id: str) -> tuple[Role, Folder] | None:
        role = self.session.get(Role, role_id, with_for_update=True, populate_existing=True)
        folder = self.session.get(Folder, folder_id, with_for_update=True, populate_existing=True)
        return (role, folder) if role and folder else None

    def lock(self, grant_id: str) -> PermissionGrant | None:
        grant = self.get(grant_id)
        if not grant or not self.lock_pair(grant.role_id, grant.folder_id):
            return None
        return self.session.get(PermissionGrant, grant_id, with_for_update=True, populate_existing=True)

    def set_enabled(self, grant: PermissionGrant, enabled: bool, *, actor: str, reason: str) -> None:
        if grant.enabled == enabled or not actor.strip() or not reason.strip():
            raise ValueError("Invalid grant lifecycle transition")
        grant.enabled = enabled
        grant.expires_at = None
        grant.scheduled_by = None
        grant.schedule_reason = None
        grant.disabled_at = None if enabled else datetime.now(UTC)
        grant.disabled_by = None if enabled else actor
        grant.disable_reason = None if enabled else reason
        self.session.flush()

    def lock_many(self, ids: list[str]) -> list[PermissionGrant]:
        """Acquire parent locks in stable order before any grant locks."""
        rows = self.session.execute(
            select(PermissionGrant.role_id, PermissionGrant.folder_id).where(PermissionGrant.id.in_(ids))
        ).all()
        for model, keys in ((Role, {r.role_id for r in rows}), (Folder, {r.folder_id for r in rows})):
            self.session.scalars(select(model).where(model.id.in_(keys)).order_by(model.id).with_for_update()).all()
        statement = (select(PermissionGrant).where(PermissionGrant.id.in_(ids))
                     .order_by(PermissionGrant.id).with_for_update().execution_options(populate_existing=True))
        return list(self.session.scalars(statement))

    def due_ids(self, now: datetime, limit: int) -> list[str]:
        statement = (select(PermissionGrant.id)
                     .where(PermissionGrant.enabled.is_(True), PermissionGrant.expires_at <= now)
                     .order_by(PermissionGrant.expires_at, PermissionGrant.id).limit(limit))
        return list(self.session.scalars(statement))

    def list_for_role(self, role_id: str) -> list[PermissionGrant]:
        statement = (
            select(PermissionGrant)
            .where(PermissionGrant.role_id == role_id, PermissionGrant.enabled.is_(True))
            .order_by(PermissionGrant.created_at)
        )
        return [grant for grant in self.session.scalars(statement) if grant.access_enabled]

    def list_for_folder(self, folder_id: str) -> list[PermissionGrant]:
        statement = (
            select(PermissionGrant)
            .where(PermissionGrant.folder_id == folder_id, PermissionGrant.enabled.is_(True))
            .execution_options(populate_existing=True)
            .order_by(PermissionGrant.created_at)
        )
        return [grant for grant in self.session.scalars(statement) if grant.access_enabled]

    def list(self) -> list[PermissionGrant]:
        return list(self.session.scalars(select(PermissionGrant).order_by(PermissionGrant.created_at)))

    def update(
        self,
        grant: PermissionGrant,
        *,
        permission: DbPermission | str | None = None,
        recursive: bool | None = None,
    ) -> PermissionGrant:
        if permission is not None:
            grant.permission = permission if isinstance(permission, DbPermission) else DbPermission(permission)
        if recursive is not None:
            grant.recursive = recursive
        self.session.flush()
        return grant

    def delete(self, grant: PermissionGrant) -> None:
        if grant.enabled:
            raise ValueError("Disable the grant before deletion")
        self.session.delete(grant)
        self.session.flush()
