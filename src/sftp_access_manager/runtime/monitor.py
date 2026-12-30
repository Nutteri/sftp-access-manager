"""One-shot host collector for an independently scheduled monitor. No API credentials."""
import argparse
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, SecretStr
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from sftp_access_manager.core.host_layout import host_roots
from sftp_access_manager.database.connection import build_engine_from_settings, validate_database_startup
from sftp_access_manager.database.models import ManagedSftpRoot
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.linux.executor import capacity_percent, database_expiry, management_response
from sftp_access_manager.runtime.acceptance import secure_input
from sftp_access_manager.runtime.install_plan import ETC, Site
from sftp_access_manager.runtime.operations import RootStatus, observe
from sftp_access_manager.runtime.profiles import DatabaseProfile, WorkerProfile
from sftp_access_manager.runtime.scheduler import scheduled_phases


class Sample(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    identifier: UUID
    at: AwareDatetime
    backup_age_seconds: int | None = None
    management_days: int | None = None
    database_days: int | None = None
    minimum_free_percent: int | None = None
    roots: list[RootStatus | None]

    def healthy(self) -> bool:
        return (self.backup_age_seconds is not None and 0 <= self.backup_age_seconds <= 86400
                and self.minimum_free_percent is not None and 15 <= self.minimum_free_percent <= 100
                and self.management_days is not None and self.management_days >= 30
                and self.database_days is not None and self.database_days >= 30
                and len(self.roots) == 2 and all(r and r.healthy and set(r.phases) == set(scheduled_phases(True))
                                                for r in self.roots))


def collect(backup: datetime | None) -> Sample:
    now = datetime.now(UTC)
    sample = Sample(identifier=uuid4(), at=now, roots=[])
    if backup and backup.tzinfo and backup <= now:
        sample.backup_age_seconds = int((now - backup).total_seconds())
    site = Site.model_validate_json(secure_input(ETC + "/site.json"))
    roots = host_roots(list(site.roots))
    try:
        sample.management_days = (management_response(site.management_host) - now).days
    except Exception:
        pass  # Missing observations are unhealthy. Never emit response bodies or connection errors.
    try:
        sample.database_days = (database_expiry(site.database_host, site.database_port, verify=True) - now).days
    except Exception:
        pass
    try:
        sample.minimum_free_percent = min(capacity_percent(path) for path in
                                          ("/var/lib/pgsql", "/var/log", "/opt", *site.roots))
    except Exception:
        pass
    for root in roots:
        status = None
        try:
            name = "profile" if root.path == site.worker_root else root.group
            profile = WorkerProfile.model_validate_json(secure_input(ETC + "/worker/" + name + ".json"))
            if profile.managed_root != root.path or any(getattr(profile, k) != getattr(site, k)
                                                        for k in DatabaseProfile.model_fields):
                raise ValueError("Unexpected worker scope")
            settings = profile.settings(SecretStr(secure_input(ETC + "/worker/database-password")))
            engine = build_engine_from_settings(settings)
            try:
                validate_database_startup(engine, settings)
                with Session(engine) as db:
                    db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
                    db.execute(text("SET LOCAL statement_timeout = '5s'"))
                    if set(db.scalars(select(ManagedSftpRoot.path))) != set(site.roots):
                        raise ValueError("Unexpected roots")
                    bind_worker(db, root.path)
                    stamp = db.execute(text("SELECT timezone('UTC', clock_timestamp())")).scalar_one()
                    if abs(stamp - datetime.now(UTC).replace(tzinfo=None)) > timedelta(seconds=5):
                        raise ValueError("Clock mismatch")
                    status = observe(db, stamp, profile.poll_seconds)
            finally:
                engine.dispose()
        except Exception:
            status = None
        sample.roots.append(status)
    return sample


def watchdog(sample: Sample, now: datetime, receipt: UUID | None) -> int:
    # Called by the independent observer with its own clock and receiver acknowledgement.
    if not timedelta(0) <= now - sample.at <= timedelta(seconds=120):
        return 2
    if sample.healthy():
        return 0
    return 1 if receipt == sample.identifier else 2


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verified-backup-at")
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--receipt")
    args = parser.parse_args()
    try:
        if args.watch:
            sample = Sample.model_validate_json(input())
            code = watchdog(sample, datetime.now(UTC), UUID(args.receipt) if args.receipt else None)
            print(("healthy", "incident_acknowledged", "escalate")[code])
            return code
        sample = collect(datetime.fromisoformat(args.verified_backup_at) if args.verified_backup_at else None)
        print(sample.model_dump_json())
        return 0 if sample.healthy() else 1
    except Exception:
        print("escalate")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
