"""Role repository."""

from __future__ import annotations

from sqlalchemy import select

from sftp_access_manager.database.models import Role
from sftp_access_manager.database.repositories.base import Repository


class RoleRepository(Repository):
    """CRUD operations for roles."""

    def create(self, *, name: str, linux_group: str, description: str | None = None) -> Role:
        role = Role(
            name=name,
            linux_group=linux_group,
            description=description,
        )
        self.session.add(role)
        self.session.flush()
        return role

    def get(self, role_id: str) -> Role | None:
        return self.session.scalar(select(Role).where(Role.id == role_id, ~Role.retired))

    def lock(self, role_id: str) -> Role | None:
        return self.session.scalar(select(Role).where(Role.id == role_id, ~Role.retired)
                                   .with_for_update().execution_options(populate_existing=True))

    def reserved_gids(self) -> set[int]:
        """Host allocator only. Project numbers across roots including retired rows."""
        gid = Role.__table__.c.managed_gid
        return set(self.session.scalars(select(gid).where(gid.is_not(None))))

    def get_by_group(self, group: str) -> Role | None:
        return self.session.scalars(select(Role).where(Role.linux_group == group, ~Role.retired)).one_or_none()

    def get_by_name(self, name: str) -> Role | None:
        statement = select(Role).where(Role.name == name, ~Role.retired)
        return self.session.scalars(statement).one_or_none()

    def list(self) -> list[Role]:
        return list(self.session.scalars(select(Role).where(~Role.retired).order_by(Role.name)))

    def update(
        self,
        role: Role,
        *,
        name: str | None = None,
        linux_group: str | None = None,
        description: str | None = None,
    ) -> Role:
        if name is not None:
            role.name = name
        if linux_group is not None:
            role.linux_group = linux_group
        if description is not None:
            role.description = description
        self.session.flush()
        return role

    def delete(self, role: Role) -> None:
        self.session.delete(role)
        self.session.flush()
