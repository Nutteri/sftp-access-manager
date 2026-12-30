"""Root-local accountability, independent of host account metadata."""
from sqlalchemy import ForeignKey, ForeignKeyConstraint, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from sftp_access_manager.database.base import Base, IdMixin
from sftp_access_manager.database.models.identity import RootOwned


class Team(RootOwned, IdMixin, Base):
    __tablename__ = "ownership_teams"
    __table_args__ = (UniqueConstraint("root_id", "name", name="uq_team_name"),
                      UniqueConstraint("root_id", "id", name="uq_team_identity"))
    root_id: Mapped[str] = mapped_column(ForeignKey("managed_sftp_roots.id"))
    name: Mapped[str]


class Member(RootOwned, Base):
    __tablename__ = "ownership_members"
    __table_args__ = (
        ForeignKeyConstraint(["root_id", "team_id"], ["ownership_teams.root_id", "ownership_teams.id"]),
        ForeignKeyConstraint(["principal_id", "root_id"], ["administrator_roots.principal_id", "administrator_roots.root_id"],
                             ondelete="CASCADE"),
    )
    root_id: Mapped[str] = mapped_column(primary_key=True)
    team_id: Mapped[str] = mapped_column(primary_key=True)
    principal_id: Mapped[str] = mapped_column(primary_key=True)


class Responsibility(RootOwned, Base):
    __tablename__ = "resource_responsibilities"
    __table_args__ = (
        ForeignKeyConstraint(["root_id", "team_id"], ["ownership_teams.root_id", "ownership_teams.id"],
                             name="fk_owner_team"),
        ForeignKeyConstraint(["root_id", "destination"], ["ownership_teams.root_id", "ownership_teams.id"],
                             name="fk_pending_team"),
    )
    root_id: Mapped[str] = mapped_column(ForeignKey("managed_sftp_roots.id"), primary_key=True)
    kind: Mapped[str] = mapped_column(primary_key=True)
    resource_id: Mapped[str] = mapped_column(primary_key=True)
    team_id: Mapped[str | None]
    revision: Mapped[int] = mapped_column(default=1)
    requester: Mapped[str | None]
    destination: Mapped[str | None]
    reason: Mapped[str | None]
    __mapper_args__ = {"version_id_col": revision}
