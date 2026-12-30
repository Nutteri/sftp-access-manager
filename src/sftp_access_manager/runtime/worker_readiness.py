"""Require live worker progress in the expected database before commissioning."""
from datetime import datetime
from time import monotonic, sleep

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.host_layout import host_roots
from sftp_access_manager.database.connection import build_engine_from_settings
from sftp_access_manager.database.models import ManagedSftpRoot, WorkerSlot
from sftp_access_manager.linux.executor import CommandExecutor, protected_text
from sftp_access_manager.linux.sshd import checked
from sftp_access_manager.runtime.install_plan import ETC, Site
from sftp_access_manager.runtime.profiles import DatabaseProfile, WorkerProfile
from sftp_access_manager.worker.queue import clock


def generation(executor: CommandExecutor, unit: str) -> tuple[str, str, str]:
    props = checked(executor, ("systemctl", "show", unit, "-p",
                               "ActiveState,MainPID,NRestarts,InvocationID,Result"))
    values = dict(line.split("=", 1) for line in props.splitlines() if "=" in line)
    if (values.get("ActiveState") != "active" or values.get("Result") != "success"
            or int(values.get("MainPID", "0")) <= 1 or not values.get("InvocationID")):
        raise RuntimeError("Worker unavailable: " + unit)
    return values["MainPID"], values["NRestarts"], values["InvocationID"]


def wait_for_progress(executor: CommandExecutor, unit: str, db: Session, profile: WorkerProfile) -> None:
    initial = generation(executor, unit)
    start = clock(db)
    deadline = monotonic() + 20 + 3 * profile.poll_seconds
    previous: tuple[str, datetime] | None = None
    expected = "idle" if profile.real_execution_enabled else "disabled"
    query = (select(WorkerSlot.instance, WorkerSlot.heartbeat_at, WorkerSlot.state)
             .join(ManagedSftpRoot, ManagedSftpRoot.id == WorkerSlot.root_id)
             .where(ManagedSftpRoot.path == profile.managed_root))
    while monotonic() < deadline:
        row = db.execute(query).one_or_none()
        now = clock(db)
        db.rollback()
        if generation(executor, unit) != initial:
            raise RuntimeError("Worker restarted during readiness check: " + unit)
        if row and row.state == expected and start <= row.heartbeat_at <= now:
            if previous and previous[0] == row.instance and row.heartbeat_at > previous[1]:
                return
            previous = (row.instance, row.heartbeat_at)
        else:
            previous = None
        sleep(1)
    raise RuntimeError("No sustained worker heartbeat: " + unit)


def verify_workers(executor: CommandExecutor, site: Site, *, all_roots: bool = False) -> None:
    for root in host_roots(list(site.roots)):
        primary = root.path == site.worker_root
        if not primary and not all_roots:
            continue
        name = "profile" if primary else root.group
        unit = "sftp-manager-worker" + ("" if primary else "@" + root.group) + ".service"
        profile = WorkerProfile.model_validate_json(protected_text(f"{ETC}/worker/{name}.json"))
        if profile.managed_root != root.path or any(
                getattr(profile, key) != getattr(site, key) for key in DatabaseProfile.model_fields):
            raise ValueError("Worker scope or database mismatch")
        password = SecretStr(protected_text(ETC + "/worker/database-password"))
        engine = build_engine_from_settings(profile.settings(password))
        try:
            with Session(engine) as db:
                wait_for_progress(executor, unit, db, profile)
        finally:
            engine.dispose()
