"""One human's authorization for one managed target in one customer root."""
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, Index, String, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sftp_access_manager.database.base import Base, IdMixin, TimestampMixin, utc_now
from sftp_access_manager.database.models.enums import DbPrincipalType
from sftp_access_manager.database.models.identity import RootOwned

if TYPE_CHECKING:
    from sftp_access_manager.database.models import EndUserRoot, Job, Principal, User


class Entitlement(RootOwned, IdMixin, TimestampMixin, Base):
    __tablename__ = "entitlements"
    __table_args__ = (
        Index("uq_live_entitlement", "principal_id", "target_id", unique=True,
              postgresql_where=text("deleted_at IS NULL"), sqlite_where=text("deleted_at IS NULL")),
    )
    root_id: Mapped[str] = mapped_column(ForeignKey("managed_sftp_roots.id"), index=True)
    principal_id: Mapped[str] = mapped_column(ForeignKey("principals.id"))
    target_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    target_name: Mapped[str] = mapped_column(String(32))
    created_by_id: Mapped[str] = mapped_column(ForeignKey("principals.id"))
    expires_at: Mapped[datetime | None]
    disabled_at: Mapped[datetime | None]
    deleted_at: Mapped[datetime | None]
    provisioning_job_id: Mapped[str | None] = mapped_column(ForeignKey("jobs.id"))
    removal_job_id: Mapped[str | None] = mapped_column(ForeignKey("jobs.id"))
    provisioning_job: Mapped["Job | None"] = relationship("Job", foreign_keys=[provisioning_job_id])
    target: Mapped["User | None"] = relationship("User")
    principal: Mapped["Principal"] = relationship("Principal", foreign_keys=[principal_id])

    membership: Mapped["EndUserRoot | None"] = relationship(
        "EndUserRoot", primaryjoin="foreign(Entitlement.principal_id) == EndUserRoot.principal_id",
        viewonly=True, uselist=False,
    )

    @property
    def effective(self) -> bool:
        if self.provisioning_job_id and (
            not self.provisioning_job or self.provisioning_job.root_id != self.root_id
            or self.provisioning_job.status != "succeeded"
        ):
            return False
        return bool(self.target and self.target.root_id == self.root_id and self.target.access_enabled
                    and self.membership and self.membership.root_id == self.root_id
                    and self.principal.principal_type == DbPrincipalType.END_USER
                    and self.principal.is_active and not self.principal.deleted_at
                    and not self.disabled_at and not self.deleted_at
                    and (not self.expires_at or self.expires_at > utc_now().replace(tzinfo=None)))
