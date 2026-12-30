"""One bounded maintenance run per systemd timer activation."""
from dataclasses import asdict
import logging

from pydantic import Field, SecretStr, model_validator
from sqlalchemy.orm import Session, sessionmaker
from typing import Self

from sftp_access_manager.config.settings import Settings
from sftp_access_manager.core.grant_batch import expire_due
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.database.connection import build_engine_from_settings, validate_database_startup
from sftp_access_manager.identity.credentials import expire_credentials
from sftp_access_manager.identity.entitlements import expire_due as expire_entitlements
from sftp_access_manager.linux.executor import service_credentials
from sftp_access_manager.runtime.profiles import DatabaseProfile
from sftp_access_manager.worker.phase_journal import journal
from sftp_access_manager.worker.scheduled import acquire, inventory, record, scan


class Schedule(DatabaseProfile):
    managed_root: str
    process_expiry: bool = False
    enforce_expiry: bool = False
    queue_repairs: bool = False
    max_actions: int = Field(default=100, ge=1, le=500)

    @model_validator(mode="after")
    def check_root(self) -> Self:
        HostRoot(self.managed_root)
        if self.enforce_expiry and not self.process_expiry:
            raise ValueError("Automatic enforcement requires expiry processing")
        return self

    def settings(self, password: SecretStr) -> Settings:
        return Settings(database_url=self._url("sftpm_scheduler", password), database_require_ssl=True,
                        database_ssl_mode="verify-full", database_validate_on_startup=True,
                        managed_roots=[self.managed_root], sftp_root=self.managed_root,
                        managed_host=True, real_execution_enabled=False, enable_real_inventory=True,
                        portal_wrapping_key=None)


def scheduled_phases(process_expiry: bool) -> tuple[str, ...]:
    expiry = ("entitlements", "credentials", "grants") if process_expiry else ()
    return expiry + ("drift", "findings")


def run(factory: sessionmaker[Session], profile: Schedule, settings: Settings) -> int:
    phases = scheduled_phases(profile.process_expiry)
    failed = False
    for phase in phases:
        try:
            with factory.begin() as db:
                if not acquire(db, profile.managed_root):
                    logging.warning("Scheduler busy, skipped %s", phase)
                    continue
                journal(factory, db, phase)
                db.info["enforce_expiry"] = profile.enforce_expiry and phase != "drift"
                details: dict[str, object]
                if phase == "findings":
                    from sqlalchemy import text
                    from sftp_access_manager.core.findings import ingest
                    from sftp_access_manager.core.resource_health import resource_health
                    if db.get_bind().dialect.name == "postgresql":
                        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                                   {"key": "ownership:" + db.info["root_id"]})
                    service = inventory(db, settings)
                    report = resource_health(db, service, True)
                    ingest(db, report, None, service)
                    details = {"differences": report.differences, "incomplete": report.incomplete}
                elif phase == "entitlements":
                    details = {"expired": expire_entitlements(db)}
                elif phase == "credentials":
                    details = {"expired": expire_credentials(db)}
                elif phase == "grants":
                    details = {"expired": expire_due(db, inventory(db, settings))}
                else:
                    details = asdict(scan(db, inventory(db, settings),
                                          queue=profile.queue_repairs, limit=profile.max_actions))
                    details["queue_enabled"] = profile.queue_repairs
                record(db, phase, "success", details)
            logging.info("Completed %s %s", phase, details)
        except Exception as exc:
            failed = True
            category = type(exc).__name__
            logging.error("Scheduler phase %s failed (%s)", phase, category)
            with factory.begin() as db:
                if acquire(db, profile.managed_root):
                    record(db, phase, "failed", {"error_type": category})
    return int(failed)


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    credentials = service_credentials("scheduler")
    profile = Schedule.model_validate_json(credentials["profile.json"])
    settings = profile.settings(SecretStr(credentials["database-password"]))
    engine = build_engine_from_settings(settings)
    try:
        validate_database_startup(engine, settings)
        return run(sessionmaker(engine, autoflush=False, expire_on_commit=False), profile, settings)
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
