"""Operator entry point for the managed OpenSSH include and chroots."""
import argparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.config.settings import get_settings
from sftp_access_manager.core.host_layout import host_roots
from sftp_access_manager.database.connection import build_engine_from_settings, validate_database_startup
from sftp_access_manager.database.models import ManagedSftpRoot, User
from sftp_access_manager.linux.executor import CommandExecutor, RealCommandExecutor, host_lock, protected_text
from sftp_access_manager.linux.host import BACKUP, COMMANDS, fingerprints, install_policy, snapshot
from sftp_access_manager.linux.sshd import render, revision


def reconcile(db: Session, executor: CommandExecutor, confirmation: str | None, *, rollback: bool = False) -> None:
    registered = list(db.scalars(select(ManagedSftpRoot).with_for_update()))
    roots = host_roots([item.path for item in registered])
    users = {item.path: set(db.scalars(select(User.username).where(User.root_id == item.id)))
             for item in registered}
    main_config, previous = snapshot()
    candidate = protected_text(BACKUP) if rollback else render(roots)
    if confirmation:
        install_policy(executor, roots, users, confirmation, rollback=rollback)
        print("Managed SSH policy validated and reloaded.")
    else:
        print(candidate)
        print("Plan SHA256", revision(main_config, previous, candidate))
    print("Host fingerprints", *fingerprints(executor))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rollback", action="store_true", help="Plan restoration of the previous managed include")
    parser.add_argument("--apply", metavar="PLAN_SHA256", help="Apply a reviewed plan and reload after validation")
    args = parser.parse_args()
    settings = get_settings()
    if settings.database_ssl_mode != "verify-full" or not settings.database_require_ssl:
        parser.error("Use a verified PostgreSQL installer connection")
    engine = build_engine_from_settings(settings)
    executor = RealCommandExecutor(enable_real_execution=True, host_environment=True, allowed_commands=COMMANDS)
    try:
        validate_database_startup(engine, settings)
        with host_lock(), Session(engine) as db:
            reconcile(db, executor, args.apply, rollback=args.rollback)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
