"""Collect deployment evidence after lab exercises, without approving work or changing services."""
import argparse
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
import json

from pydantic import SecretStr
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from sftp_access_manager.core.host_layout import HostRoot, host_roots
from sftp_access_manager.database.connection import build_engine_from_settings, validate_database_startup
from sftp_access_manager.database.models import ManagedSftpRoot, User, WorkerSlot
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.linux.acceptance import COMMANDS, check_account, check_jail, services
from sftp_access_manager.linux.authorized_keys import normalize_public_key_line
from sftp_access_manager.linux.executor import (
    CommandExecutor, RealCommandExecutor, installation_environment, protected_path, protected_text,
)
from sftp_access_manager.linux.host import fingerprints, snapshot
from sftp_access_manager.linux.installation import health, identities, preflight
from sftp_access_manager.linux.sshd import checked, render
from sftp_access_manager.runtime import activation
from sftp_access_manager.runtime.install_plan import ETC, Site
from sftp_access_manager.runtime.profiles import ApiProfile, DatabaseProfile, WorkerProfile
from sftp_access_manager.runtime.scheduler import Schedule
from sftp_access_manager.runtime.release_evidence import check_evidence


def secure_input(path: str) -> str:
    info = protected_path(path, directory=False)
    if not info or info.st_mode & 0o7777 != 0o600 or info.st_gid:
        raise PermissionError("Unsafe credential source")
    return protected_text(path).removesuffix("\n")


def check_profiles(site: Site, api: ApiProfile, worker: WorkerProfile, host: WorkerProfile,
                   schedule: Schedule) -> None:
    for profile in (api, worker, host, schedule):
        if any(getattr(site, name) != getattr(profile, name) for name in DatabaseProfile.model_fields):
            raise ValueError("Database mismatch")
    if (api.public_origin != "https://" + site.management_host or api.portal_host != site.portal_host
            or api.portal_port != site.portal_port or not api.enable_real_inventory
            or any(p.managed_root != site.worker_root for p in (worker, host, schedule))
            or not schedule.enforce_expiry or not schedule.process_expiry or not all(p.real_execution_enabled and p.managed_host
                                                     for p in (worker, host))
            or worker != host or worker.enforce_expiry != schedule.enforce_expiry
            or not {"authorized_keys_sync", "authorized_keys_remove"}.issubset(host.capabilities)):
        raise ValueError("Incomplete operational profiles")


def check_progress(db: Session, now: datetime, profile: WorkerProfile) -> None:
    slot = db.get(WorkerSlot, db.info["root_id"])
    if (not slot or slot.state != "idle" or slot.token or slot.action_id
            or not timedelta(0) <= now - slot.heartbeat_at <= timedelta(seconds=max(60, profile.poll_seconds * 3))):
        raise ValueError("Expected a healthy quiescent worker")
    check_evidence(db, now)


def inspect_root(engine: Engine, executor: CommandExecutor, root: HostRoot) -> int:
    with Session(engine, autoflush=False) as db:
        db.execute(text("SET TRANSACTION READ ONLY"))
        bind_worker(db, root.path)
        if not db.info.get("root_id"):
            raise ValueError("Root unregistered")
        users = list(db.scalars(select(User)))
        check_jail(executor, root, {user.username for user in users})
        active = 0
        for user in users:
            if user.access_enabled:
                keys = {normalize_public_key_line(key.public_key)
                        for key in user.inbound_authorized_keys if key.authorized}
                check_account(executor, root, user.username, keys)
                active += bool(keys)
        if not active:
            raise ValueError("Each lab root needs an enabled keyed target")
        return active


def instance_profile(site: Site, root: HostRoot, worker: WorkerProfile, schedule: Schedule) -> WorkerProfile:
    if root.path not in site.roots:
        raise ValueError("Unregistered acceptance root")
    if root.path == site.worker_root:
        return worker
    expected = worker.model_copy(update={"managed_root": root.path})
    for role in ("worker", "host", "scheduler"):
        raw = secure_input(ETC + "/" + role + "/" + root.group + ".json")
        if role == "scheduler":
            if Schedule.model_validate_json(raw) != schedule.model_copy(update={"managed_root": root.path}):
                raise ValueError("Unexpected scheduler scope")
        elif WorkerProfile.model_validate_json(raw) != expected:
            raise ValueError("Unexpected execution scope")
    return expected


def check_deployment(executor: CommandExecutor, site: Site) -> None:
    from contextlib import redirect_stdout
    from io import StringIO

    with redirect_stdout(StringIO()):
        activation.run(executor, "verify", None)
    deployed = activation.units(activation.files.read("activate")[1])
    if len(deployed) != 5 * (len(site.roots) - 1):
        raise ValueError("Incomplete multi-root activation")


def collect(executor: CommandExecutor, outcomes: dict[str, str], facts: dict[str, object]) -> None:
    def check(name: str, operation: Callable[[], object]) -> None:
        try:
            operation()
        except Exception as exc:
            outcomes[name] = "failed/" + type(exc).__name__
        else:
            outcomes[name] = "passed"

    site = Site.model_validate_json(secure_input(ETC + "/site.json"))
    roots = host_roots(list(site.roots))
    api = ApiProfile.model_validate_json(secure_input(ETC + "/api/profile.json"))
    worker = WorkerProfile.model_validate_json(secure_input(ETC + "/worker/profile.json"))
    host = WorkerProfile.model_validate_json(secure_input(ETC + "/host/profile.json"))
    schedule = Schedule.model_validate_json(secure_input(ETC + "/scheduler/profile.json"))
    facts["roots"] = len(roots)
    facts["kernel"] = checked(executor, ("uname", "-r")).strip()
    facts["platform"] = next(line for line in protected_text("/usr/lib/os-release").splitlines()
                             if line.startswith("PRETTY_NAME=")).split("=", 1)[1].strip('"')
    check("platform_and_selinux", lambda: preflight(executor))
    check("service_identities", lambda: identities(executor, installed=True))
    check("service_status", lambda: services(executor))
    check("persistent_multi_root_activation", lambda: check_deployment(executor, site))
    check("https_and_anonymous_denial", lambda: health(executor, site.management_host))

    def policy() -> None:
        if len(roots) < 2 or snapshot()[1] != render(roots) or set(api.host_fingerprints) != set(fingerprints(executor)):
            raise ValueError("Expected two or more isolated roots and matching SSH policy")

    check("ssh_policy_and_fingerprints", policy)
    check_profiles(site, api, worker, host, schedule)
    outcomes["operational_profiles"] = "passed"
    password = secure_input(ETC + "/worker/database-password")
    if password != secure_input(ETC + "/host/database-password"):
        raise ValueError("Worker credential mismatch")
    settings = worker.settings(SecretStr(password))
    engine = build_engine_from_settings(settings)
    try:
        validate_database_startup(engine, settings)
        with Session(engine) as db:
            db.execute(text("SET TRANSACTION READ ONLY"))
            if set(db.scalars(select(ManagedSftpRoot.path))) != set(site.roots):
                raise ValueError("Site and database roots differ")
            outcomes["database_tls_and_roots"] = "passed"

        def progress(root: HostRoot) -> None:
            scoped = instance_profile(site, root, worker, schedule)
            with Session(engine) as db:
                db.execute(text("SET TRANSACTION READ ONLY"))
                bind_worker(db, root.path)
                now = db.execute(text("SELECT timezone('UTC', clock_timestamp())")).scalar_one()
                check_progress(db, now, scoped)

        for index, root in enumerate(roots, 1):
            check(f"worker_scheduler_and_key_lifecycle_{index}", lambda: progress(root))
            check(f"jail_and_active_accounts_{index}", lambda: inspect_root(engine, executor, root))
    finally:
        engine.dispose()


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    outcomes: dict[str, str] = {}
    facts: dict[str, object] = {}
    try:
        installation_environment()
        executor = RealCommandExecutor(enable_real_execution=True, allowed_commands=COMMANDS | activation.COMMANDS,
                                       host_environment=True, timeout_seconds=240)
        collect(executor, outcomes, facts)
    except Exception as exc:
        outcomes["collection"] = "failed/" + type(exc).__name__
    ok = bool(outcomes) and all(value == "passed" for value in outcomes.values())
    print(json.dumps({"timestamp": datetime.now(UTC).isoformat(), "facts": facts, "checks": outcomes,
                      "automated_checks_passed": ok, "live_signoff": "requires independent evidence"}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
