"""Managed user repository."""

from __future__ import annotations

from sqlalchemy import select

from sftp_access_manager.database.models import Folder, Role, User
from sftp_access_manager.database.repositories.base import Repository


class UserRepository(Repository):
    """CRUD operations for managed users."""

    def create(
        self,
        *,
        username: str,
        enabled: bool = True,
        description: str | None = None,
        owner: str | None = None,
        contact_email: str | None = None,
        sftp_root_folder: Folder | None = None,
    ) -> User:
        user = User(username=username, enabled=enabled, sftp_root_folder=sftp_root_folder,
                    description=description, owner=owner, contact_email=contact_email)
        self.session.add(user)
        self.session.flush()
        return user

    def get(self, user_id: str) -> User | None:
        return self.session.get(User, user_id)

    def lock_by_username(self, username: str) -> User | None:
        """Serialize account changes and worker operations in PostgreSQL."""
        statement = select(User).where(User.username == username).with_for_update()
        return self.session.scalars(statement.execution_options(populate_existing=True)).one_or_none()

    def get_by_username(self, username: str) -> User | None:
        statement = select(User).where(User.username == username)
        return self.session.scalars(statement).one_or_none()

    def list(self) -> list[User]:
        return list(self.session.scalars(select(User).order_by(User.username)))

    def update(
        self,
        user: User,
        *,
        username: str | None = None,
        enabled: bool | None = None,
        sftp_root_folder: Folder | None = None,
    ) -> User:
        if username is not None:
            user.username = username
        if enabled is not None:
            user.enabled = enabled
        if sftp_root_folder is not None:
            user.sftp_root_folder = sftp_root_folder
        self.session.flush()
        return user

    def edit_profile(
        self, user: User, *, description: str | None, owner: str | None,
        contact_email: str | None, root: Folder | None,
    ) -> None:
        user.description = description
        user.owner = owner
        user.contact_email = contact_email
        user.sftp_root_folder = root
        self.session.flush()

    def add_role(self, user: User, role: Role) -> User:
        """Assign a role to a user."""
        if role not in user.roles:
            user.roles.append(role)
            self.session.flush()
        return user

    def remove_role(self, user: User, role: Role) -> None:
        """Remove only this user-role link, leaving the shared role and grants intact."""
        user.roles.remove(role)
        self.session.flush()

    def delete(self, user: User) -> None:
        from sftp_access_manager.database.base import utc_now
        from sftp_access_manager.database.models import Entitlement

        for grant in self.session.scalars(select(Entitlement).where(Entitlement.target_id == user.id).with_for_update()):
            grant.disabled_at = grant.disabled_at or utc_now().replace(tzinfo=None)
            grant.target = None
        self.session.delete(user)
        self.session.flush()
