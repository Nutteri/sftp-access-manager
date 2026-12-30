"""Run once from a timer, or poll for due permission grants."""

import argparse

from sftp_access_manager.identity.boundary import bind_worker
import time

from sqlalchemy.orm import Session

from sftp_access_manager.config.settings import get_settings
from sftp_access_manager.core.application_services import ReadOnlyManagementRepositories, ReadOnlyManagementService
from sftp_access_manager.core.grant_batch import expire_due
from sftp_access_manager.core.policy_engine import DEFAULT_MANAGED_ROOT
from sftp_access_manager.database.connection import build_engine_from_settings, validate_database_startup
from sftp_access_manager.database.repositories import (
    FolderRepository, PermissionGrantRepository, RoleRepository, UserRepository,
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--managed-root", default=DEFAULT_MANAGED_ROOT)
    parser.add_argument("--interval", type=int, default=0, help="Poll every N seconds. Zero runs once.")
    args = parser.parse_args()
    if args.interval < 0:
        parser.error("interval must be nonnegative")
    settings = get_settings()
    engine = build_engine_from_settings(settings)
    try:
        if settings.database_validate_on_startup:
            validate_database_startup(engine, settings)
        while True:
            with Session(engine, autoflush=False) as session, session.begin():
                bind_worker(session, args.managed_root)
                inventory = ReadOnlyManagementService(
                    ReadOnlyManagementRepositories(
                        UserRepository(session), RoleRepository(session), FolderRepository(session),
                        PermissionGrantRepository(session),
                    ),
                    settings=settings, managed_root=args.managed_root,
                )
                count = expire_due(session, inventory)
                if "root_id" in session.info:
                    from sftp_access_manager.identity.entitlements import expire_due as expire_entitlements
                    from sftp_access_manager.identity.credentials import expire_credentials
                    count += expire_entitlements(session)
                    count += expire_credentials(session)
            if count:
                print(f"Expired {count} grants or entitlements", flush=True)
                continue
            if not args.interval:
                break
            time.sleep(args.interval)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
