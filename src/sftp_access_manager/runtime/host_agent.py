"""One-shot system helper. Accept only a fenced database claim, never commands."""
from pydantic import SecretStr
from sqlalchemy.orm import Session

from sftp_access_manager.core.execution_policy import ExecutionPolicy, ExecutionPolicyMode
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.database import execution
from sftp_access_manager.database.connection import build_engine_from_settings, validate_database_startup
from sftp_access_manager.identity.boundary import bind_worker
from sftp_access_manager.linux.executor import RealCommandExecutor, host_lock, protected_path, service_credentials
from sftp_access_manager.linux.host import group_id, jail_access
from sftp_access_manager.linux.login import local_targets
from sftp_access_manager.linux.runtime_labels import verify_root
from sftp_access_manager.linux.sshd import checked
from sftp_access_manager.runtime.profiles import WorkerProfile
from sftp_access_manager.worker.apply import WorkerApplyService
from sftp_access_manager.worker.dispatch import dispatch
from sftp_access_manager.worker.queue import Claim, lock_slot
from sftp_access_manager.worker.runtime_policy import COMMANDS, HOST_CAPABILITIES


def reserve_host(db: Session, profile: WorkerProfile) -> str | None:
    """Commit helper ownership before touching Linux. Never resume a started handoff."""
    if not profile.real_execution_enabled or not profile.managed_host:
        return None
    bind_worker(db, profile.managed_root)
    execution.protect(db)
    slot = lock_slot(db, "host")
    if slot and slot.token and slot.state == "host_pending":
        if db.info.get("protected_execution"):
            execution.handoff(db, slot)
        else:
            slot.state = "host_started"
        return slot.token
    return None


def process(db: Session, profile: WorkerProfile, token: str | None = None) -> str:
    if not profile.real_execution_enabled or not profile.managed_host:
        return "disabled"
    root = HostRoot(profile.managed_root)
    bind_worker(db, root.path)
    if not db.info.get("root_id"):
        raise ValueError("Unregistered host root")
    execution.protect(db)
    slot = lock_slot(db, "host")
    if not slot or slot.token != token or (slot.token and slot.state != "host_started"):
        return "idle"
    caps = frozenset(profile.capabilities) & HOST_CAPABILITIES
    # No generic privileged filesystem, SSH configuration or service control actions.
    commands = frozenset({"getent", "stat", "getfacl", "getenforce", "matchpathcon",
                          "restorecon", "/usr/sbin/sshd"}).union(*(COMMANDS[c] for c in caps))
    executor = RealCommandExecutor(enable_real_execution=True, host_environment=True,
                                   allowed_commands=commands - {"chmod", "chown", "mkdir", "setfacl"})
    if not slot.action_id or not slot.token:
        if not slot.token and "usermod" in commands:
            from sftp_access_manager.runtime.login_probe import observe_one
            observe_one(db, root, executor)
        return "idle"
    if checked(executor, ("getenforce",)).strip() != "Enforcing":
        raise RuntimeError("Host provisioning requires enforcing SELinux")
    info = protected_path(root.path, directory=True)
    protected_path(root.keys, directory=True)
    verify_root(executor, root, keys=True)
    gid, _ = local_targets(root)
    if not info or info.st_gid != gid or gid != group_id(executor, root) or info.st_mode & 0o7777 != 0o750:
        raise RuntimeError("Host root ownership or mode mismatch")
    jail_access(executor, root)
    worker = WorkerApplyService(
        db, executor=executor, managed_roots=(root.path,), real_execution_enabled=True,
        execution_policy=ExecutionPolicy(mode=ExecutionPolicyMode.RESTRICTED_CAPABILITIES,
                                         allowed_capabilities=caps, enforce_expiry=profile.enforce_expiry), commit_on_finish=False,
    )
    worker.apply.host_root = root
    return dispatch(worker, slot.instance, Claim(slot.token, slot.action_id), profile.claim_timeout_seconds)


def main() -> None:
    credentials = service_credentials("host")
    profile = WorkerProfile.model_validate_json(credentials["profile.json"])
    settings = profile.settings(SecretStr(credentials["database-password"]))
    engine = build_engine_from_settings(settings)
    try:
        validate_database_startup(engine, settings)
        with host_lock(wait=True), Session(engine, autoflush=False) as db:
            with db.begin():
                token = reserve_host(db, profile)
            with db.begin():
                process(db, profile, token)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
