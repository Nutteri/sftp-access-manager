"""Worker composition, non-mutating preflight and supervised polling."""
import argparse
import logging
import signal
from threading import Event
from types import FrameType
from uuid import uuid4

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.execution_policy import ACTION_CAPABILITIES
from sftp_access_manager.database.connection import build_engine_from_settings, validate_database_startup
from sftp_access_manager.database import execution
from sftp_access_manager.database.models import WorkerSlot
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.linux.executor import service_credentials, validate_worker_mount
from sftp_access_manager.runtime.profiles import WorkerProfile
from sftp_access_manager.worker.apply import WorkerApplyService
from sftp_access_manager.worker.dispatch import dispatch
from sftp_access_manager.worker.queue import claim_one, clock, lock_slot
from sftp_access_manager.worker.runtime_policy import HOST_CAPABILITIES, HOST_KINDS, WRITABLE_CAPABILITIES, ScopedWorkerExecutor


def build_worker(session: Session, profile: WorkerProfile) -> WorkerApplyService:
    root = profile.managed_root
    bind_worker(session, root)
    if not session.info.get("root_id") or session.info.get("root_path") != root:
        raise ValueError("Worker requires an installed root")
    execution.protect(session)
    policy = profile.policy()
    local = policy.allowed_capabilities
    if profile.managed_host:
        local = local - HOST_CAPABILITIES
    return WorkerApplyService(
        session, executor=ScopedWorkerExecutor(root, local, managed_host=profile.managed_host),
        managed_roots=(root,), real_execution_enabled=profile.real_execution_enabled,
        execution_policy=policy, commit_on_finish=False,
    )


def tick(factory: sessionmaker[Session], profile: WorkerProfile, instance: str) -> str:
    with factory.begin() as session:
        worker = build_worker(session, profile)
        claim = claim_one(worker, instance, profile.claim_timeout_seconds,
                          host_kinds=HOST_KINDS.intersection(
                              k.value for k, cap in ACTION_CAPABILITIES.items() if cap in profile.capabilities
                          ) if profile.managed_host else frozenset())
    if claim is None:
        return "idle"
    with factory.begin() as session:
        worker = build_worker(session, profile)
        return dispatch(worker, instance, claim, profile.claim_timeout_seconds)


def run(factory: sessionmaker[Session], profile: WorkerProfile, stop: Event, *, once: bool = False) -> int:
    instance = str(uuid4())
    while not stop.is_set():
        result = tick(factory, profile, instance)
        if once:
            return 0 if result in {"idle", "applied"} else 1
        if result != "applied":
            stop.wait(profile.poll_seconds)
    with factory.begin() as session:
        build_worker(session, profile)
        slot = lock_slot(session, instance)
        if slot and not slot.token and slot.instance == instance:
            if session.info.get("protected_execution"):
                execution.idle(session, instance, "stopped")
            else:
                slot.state, slot.heartbeat_at = "stopped", clock(session)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Process approved actions for one registered SFTP root")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Run at most one action")
    mode.add_argument("--serve", action="store_true", help="Poll until SIGTERM or SIGINT")
    args = parser.parse_args()
    stop = Event()

    def shutdown(signum: int, frame: FrameType | None) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    credentials = service_credentials("worker")
    profile = WorkerProfile.model_validate_json(credentials["profile.json"])
    if profile.real_execution_enabled:
        if not profile.managed_host:
            raise ValueError("Host layout must be enabled before running the live service")
        if set(profile.capabilities) & WRITABLE_CAPABILITIES:
            validate_worker_mount(profile.managed_root)
    settings = profile.settings(SecretStr(credentials["database-password"]))
    engine = build_engine_from_settings(settings)
    try:
        validate_database_startup(engine, settings)
        factory = sessionmaker(engine, expire_on_commit=False, autoflush=False)
        with factory() as session:
            build_worker(session, profile)
            session.execute(select(WorkerSlot.root_id).limit(0))
        if args.once or args.serve:
            return run(factory, profile, stop, once=args.once)
        return 0
    finally:
        engine.dispose()


def entrypoint() -> int:
    try:
        return main()
    except Exception as exc:
        # Never log database URLs, action payloads or credential contents.
        logging.error("Worker halted (%s). Inspect service configuration and pending claims.", type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(entrypoint())
