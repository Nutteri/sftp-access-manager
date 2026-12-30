"""Folder repository."""

from __future__ import annotations

from pathlib import PurePosixPath

from sqlalchemy import select

from sftp_access_manager.database.models import Folder
from sftp_access_manager.database.repositories.base import Repository


class FolderRepository(Repository):
    """CRUD operations for managed folders."""

    def create(
        self,
        *,
        path: str | PurePosixPath,
        owner: str,
        group: str,
        mode: int,
        description: str | None = None,
        managed_root: str | PurePosixPath = "/srv/sftp",
    ) -> Folder:
        folder = Folder(
            path=str(path),
            owner=owner,
            group=group,
            mode=mode,
            description=description,
        )
        self.session.add(folder)
        self.session.flush()
        return folder

    def get(self, folder_id: str) -> Folder | None:
        return self.session.scalar(select(Folder).where(Folder.id == folder_id, ~Folder.retired))

    def lock(self, folder_id: str) -> Folder | None:
        return self.session.scalar(select(Folder).where(Folder.id == folder_id, ~Folder.retired)
                                   .with_for_update().execution_options(populate_existing=True))

    def ancestors_enabled(self, path: str) -> bool:
        parents = [str(parent) for parent in PurePosixPath(path).parents]
        query = select(Folder).where(Folder.path.in_(parents)).order_by(Folder.path).with_for_update()
        return all(folder.enabled and not folder.retired for folder in self.session.scalars(
            query.execution_options(populate_existing=True)))

    def get_by_path(self, path: str | PurePosixPath) -> Folder | None:
        statement = select(Folder).where(Folder.path == str(path), ~Folder.retired)
        return self.session.scalars(statement).one_or_none()

    def list(self) -> list[Folder]:
        return list(self.session.scalars(select(Folder).where(~Folder.retired).order_by(Folder.path)))

    def update(
        self,
        folder: Folder,
        *,
        owner: str | None = None,
        group: str | None = None,
        mode: int | None = None,
        description: str | None = None,
    ) -> Folder:
        if owner is not None:
            folder.owner = owner
        if group is not None:
            folder.group = group
        if mode is not None:
            folder.mode = mode
        if description is not None:
            folder.description = description
        self.session.flush()
        return folder

    def delete(self, folder: Folder) -> None:
        self.session.delete(folder)
        self.session.flush()
