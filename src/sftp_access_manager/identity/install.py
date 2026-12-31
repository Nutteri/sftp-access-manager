"""Local installation and controlled recovery using the configured database."""
import argparse
from getpass import GetPassWarning, getpass
import warnings

from sqlalchemy import select

from sftp_access_manager.config.settings import get_settings
from sftp_access_manager.database.connection import build_engine_from_settings
from sftp_access_manager.database.models import DbPrincipalType, Principal
from sftp_access_manager.database.session import build_session_factory, session_scope
from sftp_access_manager.identity.auth import audit, reset_login, set_password
from sftp_access_manager.identity.provisioning import adopt_single_root, install


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", action="append", default=[])
    parser.add_argument("--username", default="superuser")
    parser.add_argument("--adopt-single-root", metavar="CONFIRM_PATH")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--recover", action="store_true")
    modes.add_argument("--reset-restrictions", action="store_true")
    parser.add_argument("--reason", default="")
    parser.add_argument("--development", action="store_true",
                        help="Development install. Requires the same protected password prompts.")
    args = parser.parse_args()
    if args.adopt_single_root and args.root != [args.adopt_single_root]:
        parser.error("Adoption requires one --root and its exact path repeated for confirmation")
    if args.reset_restrictions:
        from sftp_access_manager.linux.executor import installation_environment
        installation_environment()
        if args.root or args.development or not args.reason.strip() or not args.reason.isprintable():
            parser.error("Use --reset-restrictions with --reason and no installation switches")
        from pydantic import SecretStr
        from sftp_access_manager.runtime.profiles import ApiProfile
        from sftp_access_manager.linux.executor import protected_text
        from sftp_access_manager.database.connection import build_engine
        profile = ApiProfile.model_validate_json(protected_text("/etc/sftp-manager/api/profile.json"))
        password_file = SecretStr(protected_text("/etc/sftp-manager/api/database-password"))
        engine = build_engine(profile._url("sftpm_api", password_file), require_ssl=True, ssl_mode="verify-full")
        with session_scope(build_session_factory(engine)) as db:
            principal = db.scalar(select(Principal).where(Principal.principal_type == DbPrincipalType.SUPERUSER,
                Principal.username == args.username, Principal.deleted_at.is_(None)).with_for_update())
            if not principal:
                parser.error("Unknown superuser")
            reset_login(db, None, principal, args.reason)
        print("Superuser login restrictions reset.")
        return
    if args.recover and (args.root or args.development):
        parser.error("Recovery requires a new password and cannot register roots")
    if not args.recover and not args.root:
        parser.error("Specify --root for each managed root")
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        try:
            password = getpass("Temporary password: ")
            if password != getpass("Repeat password: "):
                parser.error("Passwords differ")
        except (GetPassWarning, EOFError):
            parser.error("Use an interactive terminal with password echo disabled")
    engine = build_engine_from_settings(get_settings())
    with session_scope(build_session_factory(engine)) as db:
        if args.recover:
            actor = db.scalar(select(Principal).where(
                Principal.principal_type == DbPrincipalType.SUPERUSER,
                Principal.username == args.username).with_for_update())
            if not actor or actor.deleted_at:
                parser.error("Unknown superuser")
            actor.is_active = True
            actor.disabled_at = None
            set_password(db, actor, password, temporary=True)
            audit(db, None, "superuser_recovered", actor)
        else:
            install(db, args.root, args.username, password)
            if args.adopt_single_root:
                adopt_single_root(db, args.adopt_single_root)
    print("Identity configuration committed.")


if __name__ == "__main__":
    main()
