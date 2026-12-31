"""Plan, provision and activate one dedicated SFTP Manager host."""
import argparse
from base64 import b64encode
from datetime import UTC, datetime
from getpass import getpass
from pathlib import PurePosixPath
from secrets import token_bytes, token_urlsafe
import sys
import warnings
from getpass import GetPassWarning

from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from pydantic import SecretStr
from sqlalchemy import make_url, text
from sqlalchemy.orm import Session

from sftp_access_manager.runtime.host import reconcile
from sftp_access_manager.runtime import selinux

from sftp_access_manager.core.host_layout import host_roots
from sftp_access_manager.database.connection import build_engine, build_engine_from_settings, validate_database_startup
from sftp_access_manager.linux.executor import (
    CommandExecutor, RealCommandExecutor, host_lock, installation_environment, protected_digest,
    protected_files, protected_path, protected_text, provision_directory, withdraw_new_proxy,
)
from sftp_access_manager.linux.host import fingerprints, prepare_data_parent, snapshot
from sftp_access_manager.linux.installation import (
    COMMANDS, activate, health, identities, matches, preflight, publish, verify_units,
)
from sftp_access_manager.linux.sshd import checked, render
from sftp_access_manager.runtime.install_db import (
    SCHEMA_ROLES, SCRIPTS, initialize, migrate, prepare_schema_roles, roles_exist, verify_retirement,
)
from sftp_access_manager.runtime.worker_readiness import verify_workers
from sftp_access_manager.runtime.install_plan import (
    DEFINITIONS, DEPLOY, DIST, ETC, NGINX, SERVICES, UNITS, WEB, Artifact, Site, artifacts, revision,
)
from sftp_access_manager.runtime.profiles import ApiProfile, WorkerProfile
from sftp_access_manager.runtime.scheduler import Schedule

RECEIPT = ETC + "/installation.sha256"
STAMP = ETC + "/credentials.sha256"
DATABASE_READY = ETC + "/database.sha256"
UNITS_DIR = "/etc/systemd/system/"


def certificate(site: Site) -> None:
    private = ETC + "/private.pem"
    info = protected_path(private, directory=False)
    if not info or info.st_mode & 0o7777 != 0o600:
        raise ValueError("Protect the proxy private key with mode 0600")
    key = load_pem_private_key(protected_text(private).encode(), password=None)
    leaf = x509.load_pem_x509_certificate(protected_text(ETC + "/fullchain.pem").encode())
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if (site.management_host not in names.get_values_for_type(x509.DNSName)
            or not leaf.not_valid_before_utc <= datetime.now(UTC) <= leaf.not_valid_after_utc
            or key.public_key() != leaf.public_key()):
        raise ValueError("Review certificate validity, DNS name and private key")
    x509.load_pem_x509_certificates(protected_text(ETC + "/database-ca.pem").encode())


def installation_parents(executor: CommandExecutor, *, create: bool) -> None:
    for directory in ("/etc/systemd/system", "/etc/nginx/conf.d"):
        protected_path(directory, directory=True)
    missing = [path for path in ("/etc/sysusers.d", "/etc/tmpfiles.d", "/var/www")
               if protected_path(path, directory=True, missing=True) is None]
    if create:
        for directory in missing:
            provision_directory(directory, 0, 0o755)
            checked(executor, ("restorecon", directory))


def plan(site: Site, executor: CommandExecutor) -> tuple[dict[str, Artifact], dict[str, str], str]:
    preflight(executor)
    installation_parents(executor, create=False)
    certificate(site)
    snapshot()
    selinux.verify(executor, site.roots)
    for path in site.roots:
        protected_path(str(PurePosixPath(path).parent), directory=True)
    names = (*DEFINITIONS, "manager.conf", *("systemd/sftp-manager-" + unit for unit in UNITS))
    templates = {name: protected_text(DEPLOY + "/" + name) for name in names}
    scripts = {name: protected_text(DEPLOY + "/" + name) for name in SCRIPTS}
    frontend = {"index.html": protected_text(DIST + "/index.html")}
    for name in protected_files(DIST + "/assets"):
        frontend["assets/" + name] = protected_text(DIST + "/assets/" + name)
    files = artifacts(site, templates, frontend, tuple(fingerprints(executor)))
    inputs = {**scripts, "release": protected_text("/opt/sftp-manager/venv/.sftpm-release")}
    for name in ("database-ca.pem", "fullchain.pem"):
        inputs[name] = protected_digest(ETC + "/" + name)
    digest = revision(site, files, inputs)
    existing = matches(RECEIPT, digest, 0o600)
    identities(executor, installed=existing)
    if not existing:
        try:
            if protected_path(WEB, directory=True, missing=True):
                raise ValueError("Refusing to adopt an existing web directory")
        except FileNotFoundError:
            pass
    for path, item in files.items():
        try:
            if matches(path, item.content, item.mode) and not existing:
                raise ValueError("Refusing to adopt existing file " + path)
        except FileNotFoundError:
            if existing:
                raise
    return files, scripts, digest


def credentials(*, create: bool) -> dict[str, str]:
    paths = {name: f"{ETC}/{name}/database-password" for name in SERVICES}
    paths["portal"] = ETC + "/api/portal-key"
    sealed = protected_path(STAMP, directory=False, missing=True) is not None
    values: dict[str, str] = {}
    for name, path in paths.items():
        info = protected_path(path, directory=False, missing=True)
        if not info:
            if sealed or not create:
                raise ValueError("Restore missing credentials from backup")
            value = (values["worker"] if name == "host" else
                     b64encode(token_bytes(32)).decode() if name == "portal" else token_urlsafe(36))
            publish(path, value, 0o600)
        value = protected_text(path)
        matches(path, value, 0o600)
        if len(value) < 32 or not value.isascii() or not value.isprintable():
            raise ValueError("Unexpected credential format")
        values[name] = value
    if len(set(values.values())) != 4 or values["worker"] != values["host"]:
        raise ValueError("Invalid service credential separation")
    stamp = "\n".join(protected_digest(path) for path in paths.values())
    if not sealed and not create:
        raise ValueError("Missing credential inventory")
    publish(STAMP, stamp, 0o600)
    return values


def verify_logins(files: dict[str, Artifact], passwords: dict[str, str], roots: tuple[str, ...],
                  *, retired: str | None = None) -> None:
    for name, cls in (("api", ApiProfile), ("worker", WorkerProfile), ("scheduler", Schedule)):
        profile = cls.model_validate_json(files[f"{ETC}/{name}/profile.json"].content)
        password = SecretStr(passwords[name])
        settings = (profile.settings(password, SecretStr(passwords["portal"]))
                    if isinstance(profile, ApiProfile) else profile.settings(password))
        engine = build_engine_from_settings(settings)
        try:
            validate_database_startup(engine, settings)
            with engine.connect() as connection:
                if name == "worker":
                    from sftp_access_manager.database.execution import protect
                    with Session(connection) as worker_session:
                        protect(worker_session)
                if name == "worker" and retired is not None:
                    verify_retirement(connection, retired)
                registered = set(connection.exec_driver_sql("SELECT path FROM managed_sftp_roots").scalars())
                if registered != set(roots):
                    raise ValueError("Registered database roots differ from the site inventory")
        finally:
            engine.dispose()


def deployment_url(site: Site) -> str:
    warnings.simplefilter("error", GetPassWarning)
    url = make_url(site._url(site.database_admin, SecretStr(getpass("Deployment database password: "))))
    url = url.update_query_dict({"sslmode": "verify-full", "connect_timeout": "10"})
    return url.render_as_string(hide_password=False)


def apply(site: Site, executor: CommandExecutor, files: dict[str, Artifact],
          scripts: dict[str, str], digest: str) -> None:
    address = deployment_url(site)
    engine = build_engine(address, require_ssl=True)
    try:
        resume = matches(RECEIPT, digest, 0o600)
        with engine.connect() as connection:
            existing = roles_exist(connection)
            if not resume and (existing or connection.scalar(text("SELECT to_regnamespace('sftp_access_manager')"))
                               or connection.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = ANY(:roles)"),
                                                    {"roles": list(SCHEMA_ROLES.values())})):
                raise ValueError("Clean installation requires an empty schema and unused service logins")
        completed = matches(DATABASE_READY, digest, 0o600)
        if completed and (not existing or not resume):
            raise ValueError("Recorded database installation is missing. Restore it before proceeding.")
        password = ""
        if not existing:
            password = getpass("Initial superuser password: ")
            if not 15 <= len(password) <= 256 or not password.strip() or password != getpass("Repeat password: "):
                raise ValueError("Use matching initial passwords of 15 to 256 characters")
        installation_parents(executor, create=True)
        for role in SERVICES:
            provision_directory(ETC + "/" + role, 0, 0o700)
        if not resume:
            for role in SERVICES:
                if protected_files(ETC + "/" + role):
                    raise ValueError("Credential source already populated")
            if protected_path(STAMP, directory=False, missing=True):
                raise ValueError("Unexpected credential inventory")
        for definition in DEFINITIONS:
            path = "/etc/" + definition
            publish(path, files[path].content, 0o644)
        checked(executor, ("systemd-sysusers", "/etc/" + DEFINITIONS[0]))
        identities(executor, installed=True)
        publish(RECEIPT, digest, 0o600)
        checked(executor, ("systemd-tmpfiles", "--create", "/etc/" + DEFINITIONS[1]))
        provision_directory(WEB + "/assets", 0, 0o755)
        passwords = credentials(create=not existing)
        if existing:
            verify_logins(files, passwords, site.roots)
        else:
            with engine.begin() as connection:
                prepare_schema_roles(connection, resume=resume)
            migrate(address)
            initialize(engine, site.roots, password, scripts,
                       {"sftpm_" + name: passwords[name] for name in ("api", "worker", "scheduler")},
                       existing=False)
            verify_logins(files, passwords, site.roots)
        publish(DATABASE_READY, digest, 0o600)
        for path, item in files.items():
            if path != NGINX:
                publish(path, item.content, item.mode)
                checked(executor, ("restorecon", path))
        verify_units(executor, [path for path in files if path.startswith(UNITS_DIR)])
    finally:
        engine.dispose()


def start_services(site: Site, executor: CommandExecutor, files: dict[str, Artifact]) -> None:
    proxy = files[NGINX].content
    fresh = not matches(NGINX, proxy, 0o644)
    publish(NGINX, proxy, 0o644)
    try:
        checked(executor, ("restorecon", NGINX))
        verify_units(executor, [path for path in files if path.startswith(UNITS_DIR)])
        activate(executor, site.management_host, lambda: verify_workers(executor, site))
    except Exception:
        if fresh:
            withdraw_new_proxy(proxy)
            checked(executor, ("nginx", "-t"))
            checked(executor, ("systemctl", "try-reload-or-restart", "nginx.service"))
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", metavar="DIGEST")
    mode.add_argument("--ssh-plan", action="store_true")
    mode.add_argument("--ssh-apply", metavar="SSH_DIGEST")
    mode.add_argument("--activate", metavar="DIGEST")
    mode.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    installation_environment()
    executor = RealCommandExecutor(enable_real_execution=True, allowed_commands=COMMANDS | selinux.COMMANDS,
                                   host_environment=True, timeout_seconds=120)
    with host_lock():
        site = Site.model_validate_json(protected_text(ETC + "/site.json"))
        files, scripts, digest = plan(site, executor)
        if args.ssh_plan or args.ssh_apply is not None:
            if not matches(DATABASE_READY, digest, 0o600):
                raise ValueError("Install the matching release before configuring SSH")
            verify_logins(files, credentials(create=False), site.roots)
            engine = build_engine(deployment_url(site), require_ssl=True)
            try:
                with Session(engine) as db:
                    db.execute(text("SET LOCAL search_path = sftp_access_manager, pg_catalog"))
                    reconcile(db, executor, args.ssh_apply)
            finally:
                engine.dispose()
            return
        if args.apply is None and args.activate is None and not args.verify:
            for root in site.roots:
                print("Activation will create or verify worker-owned data parent", root + "/data")
            print(site.model_dump_json(indent=2), *sorted(files), "Installation digest " + digest, sep="\n")
            return
        if not args.verify and digest != (args.apply or args.activate):
            parser.error("Stale deployment plan")
        if args.apply:
            apply(site, executor, files, scripts, digest)
            print("Installation staged. Review and apply the separate SSH plan before activation.")
            return
        if (not matches(RECEIPT, digest, 0o600) or not matches(DATABASE_READY, digest, 0o600)
                or snapshot()[1] != render(host_roots(list(site.roots)))):
            raise ValueError("Install the matching release and managed SSH policy before activation")
        verify_logins(files, credentials(create=False), site.roots, retired=site.database_admin)
        for path, item in files.items():
            if path != NGINX and not matches(path, item.content, item.mode):
                raise ValueError("Missing file " + path)
        for root in host_roots(list(site.roots)):
            prepare_data_parent(executor, root, create=bool(args.activate))
        if args.activate:
            start_services(site, executor, files)
        else:
            if not matches(NGINX, files[NGINX].content, 0o644):
                raise ValueError("Missing proxy configuration")
            verify_workers(executor, site)
            health(executor, site.management_host)
        print("Service and HTTPS checks passed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        from sftp_access_manager.linux.executor import CommandFailedError

        reason = type(exc).__name__
        if isinstance(exc, CommandFailedError):
            reason = exc.result.args[0] + " failed with exit " + str(exc.result.returncode)
        elif type(exc) in (ValueError, PermissionError, FileNotFoundError, RuntimeError):
            reason = str(exc)
        print("Installation stopped", reason, file=sys.stderr)
        raise SystemExit(1) from None
