"""Local installation and controlled recovery using the configured database."""
import argparse
from getpass import getpass

from sqlalchemy import select

from sftp_access_manager.config.settings import get_settings
from sftp_access_manager.database.connection import build_engine_from_settings
from sftp_access_manager.database.models import DbPrincipalType, Principal
from sftp_access_manager.database.session import build_session_factory, session_scope
from sftp_access_manager.identity.auth import audit, set_password
from sftp_access_manager.identity.provisioning import adopt_single_root, install


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", action="append", default=[])
    parser.add_argument("--username", default="superuser")
    parser.add_argument("--adopt-single-root", metavar="CONFIRM_PATH")
    parser.add_argument("--recover", action="store_true")
    parser.add_argument("--development", action="store_true")
    args = parser.parse_args()
    if args.adopt_single_root and args.root != [args.adopt_single_root]:
        parser.error("Adoption requires one --root and its exact path repeated for confirmation")
    if args.recover and (args.root or args.development):
        parser.error("Recovery requires a new password and cannot register roots")
    if not args.recover and not args.root:
        parser.error("Specify --root for each managed root")
    if args.development:
        password = "LocalOnly-ChangeMe!"
    else:
        password = getpass("Temporary password: ")
        if password != getpass("Repeat password: "):
            parser.error("Passwords differ")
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
