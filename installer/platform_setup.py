"""Fresh-host TLS, nginx and PostgreSQL commissioning."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets
from typing import Iterator

from installer.linux.executor import ETC, STATE, RELEASE, Stop, command, directory, executable, protected, save
from installer.readiness import DATA
from installer.site import Site

NGINX = Path("/etc/nginx/nginx.conf")
ANCHOR = Path("/etc/pki/ca-trust/source/anchors/sftpm-install.crt")
PSQL = ("runuser", "-u", "postgres", "--", "/usr/bin/psql", "-X", "-v", "ON_ERROR_STOP=1", "-Atq")
DISABLE = "ALTER ROLE deployment_admin NOSUPERUSER NOLOGIN NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;"
KILL = "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename='deployment_admin';"


def certificates(site: Site, db: bool, *, preview: bool = False) -> tuple[Path, Path, Path]:
    name = "database" if db else "https"
    folder = STATE / name
    host = "127.0.0.1" if db else site.management_host
    generate = (site.database_tls if db else site.https) == "generate"
    if not generate:
        folder = Path("/root/sftpm-certs") / name
    ca, chain, key = (folder / f for f in ("ca.pem", "fullchain.pem", "private.pem"))
    if generate:
        if not db and ANCHOR.exists():
            raise Stop("Installer trust anchor already exists")
        if preview:
            return ca, chain, key
        directory(folder, 0o700)
        cakey, csr, ext = (folder / f for f in ("ca.key", "request", "extensions"))
        command("openssl", "req", "-newkey", "rsa:3072", "-nodes", "-x509", "-days", "1095",
                "-subj", "/CN=SFTPM " + name + " " + secrets.token_hex(8),
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", str(ca), "-keyout", str(cakey))
        command("openssl", "req", "-newkey", "rsa:3072", "-nodes", "-subj", "/CN=" + host[:64],
                "-keyout", str(key), "-out", str(csr))
        save(ext, "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName="
             + ("IP:" if db else "DNS:") + host + "\n")
        command("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(cakey),
                "-set_serial", "0x" + secrets.token_hex(16), "-days", "365", "-extfile", str(ext), "-out", str(chain))
    protected(key, private=True)
    protected(chain)
    trust = []
    if db or generate:
        protected(ca)
        trust = ["-CAfile", str(ca), "-no-CApath", "-no-CAstore"]
    command("openssl", "verify", *trust, "-untrusted", str(chain), "-purpose", "sslserver",
            "-verify_ip" if db else "-verify_hostname", host, str(chain))
    command("openssl", "x509", "-in", str(chain), "-noout", "-checkend", "604800")
    if command("openssl", "x509", "-in", str(chain), "-pubkey", "-noout") != command(
            "openssl", "pkey", "-in", str(key), "-passin", "pass:", "-pubout"):
        raise Stop("Certificate and key mismatch")
    return ca, chain, key


def web(site: Site) -> None:
    protected(NGINX)
    if (any(NGINX.parent.joinpath("conf.d").glob("*.conf"))
            or command("rpm", "-Vf", str(NGINX)).strip()):
        raise Stop("Require a pristine dedicated nginx installation")
    ca, chain, key = certificates(site, False)
    if site.https == "generate":
        save(ANCHOR, ca.read_bytes(), 0o644)
        command("restorecon", str(ANCHOR))
        command("update-ca-trust", "extract")
    save(ETC / "fullchain.pem", chain.read_bytes(), 0o644)
    save(ETC / "private.pem", key.read_bytes())
    paths = (str(ETC / "fullchain.pem"), str(ETC / "private.pem"))
    command("restorecon", *paths)
    command("matchpathcon", "-V", *paths)
    save(STATE / "nginx.original", NGINX.read_bytes())
    save(NGINX, "user nginx;\nworker_processes auto;\nevents { worker_connections 1024; }\n"
         "http {\n include /etc/nginx/mime.types;\n include /etc/nginx/conf.d/*.conf;\n}\n", 0o644, replace=True)
    command("restorecon", str(NGINX))
    command("nginx", "-t")


def sql(db: str, statement: str, *variables: str) -> str:
    return command(*PSQL, "-d", db, *variables, data=statement.encode())


def pg_write(file: str, content: bytes, *, append: bool = False) -> None:
    if file not in ("server.crt", "server.key", "pg_hba.conf", "postgresql.conf"):
        raise Stop("Invalid PostgreSQL file")
    command("runuser", "-u", "postgres", "--", "/usr/bin/tee", *(["-a"] if append else []),
            str(DATA / file), data=content)


def hba(site: Site, installing: bool) -> bytes:
    roles = ("deployment_admin," if installing else "") + "sftpm_api,sftpm_worker,sftpm_scheduler"
    return ("local all postgres peer\nhostssl " + site.database_name + " " + roles
            + " 127.0.0.1/32 scram-sha-256\n").encode()


def database(site: Site) -> None:
    if DATA.is_symlink() or DATA.resolve() != DATA or (DATA.exists() and any(DATA.iterdir())):
        raise Stop("Database directory must be empty")
    ca, chain, key = certificates(site, True)
    save(ETC / "database-ca.pem", ca.read_bytes(), 0o644)
    command("restorecon", "-R", str(ETC))
    command("postgresql-setup", "--initdb")
    save(STATE / "pg_hba.original", (DATA / "pg_hba.conf").read_bytes())
    pg_write("server.key", key.read_bytes())
    command("runuser", "-u", "postgres", "--", "/usr/bin/chmod", "0600", str(DATA / "server.key"))
    pg_write("server.crt", chain.read_bytes())
    pg_write("postgresql.conf", b"\nlisten_addresses='127.0.0.1'\npassword_encryption='scram-sha-256'\n"
             b"ssl=on\nssl_min_protocol_version='TLSv1.3'\nssl_cert_file='server.crt'\nssl_key_file='server.key'\n",
             append=True)
    pg_write("pg_hba.conf", hba(site, True))
    command("restorecon", "-R", str(DATA))
    command("systemctl", "enable", "--now", "postgresql")
    sql("postgres", 'CREATE ROLE deployment_admin NOLOGIN;\nCREATE DATABASE :"db" OWNER deployment_admin TEMPLATE template0 ENCODING \'UTF8\';\n'
        'REVOKE ALL ON DATABASE :"db" FROM PUBLIC;', "-v", "db=" + site.database_name)
    print("Set a unique temporary deployment_admin password. Keep it until SSH commissioning.")
    command(*PSQL, "-d", "postgres", "-c", r"\password deployment_admin", interactive=True)
    if sql("postgres", "SELECT rolpassword LIKE 'SCRAM-SHA-256$%' FROM pg_authid WHERE rolname='deployment_admin'") != "t":
        raise Stop("Missing SCRAM credential")


@contextmanager
def temporary_login(site: Site, phase: str) -> Iterator[None]:
    if phase not in ("ssh", "retire"):
        raise Stop("Unknown commissioning phase")
    unit = "sftpm-limit-" + phase
    command("systemd-run", "--unit=" + unit, "--on-active=10min", "--timer-property=AccuracySec=1s",
            executable("runuser"), *PSQL[1:], "-d", "postgres", "-c", DISABLE, "-c", KILL)
    command("systemctl", "is-active", "--quiet", unit + ".timer")
    try:
        until = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        privilege = "SUPERUSER" if phase == "ssh" else "NOSUPERUSER"
        sql("postgres", "ALTER ROLE deployment_admin LOGIN " + privilege + " VALID UNTIL :'expiry';",
            "-v", "expiry=" + until)
        yield
        sql(site.database_name, (RELEASE / "deploy/commission-login.sql").read_text(),
            "-v", "installer=deployment_admin", "-v", "phase=" + phase)
    finally:
        sql("postgres", DISABLE + "\n" + KILL)
        command("systemctl", "stop", unit + ".timer")
    if phase == "retire":
        pg_write("pg_hba.conf", hba(site, False))
        command("systemctl", "reload", "postgresql")


def verify_database(site: Site) -> None:
    if (DATA / "pg_hba.conf").read_bytes() != hba(site, False) or sql(site.database_name,
            "SELECT NOT rolcanlogin AND NOT rolsuper AND rolpassword IS NULL AND "
            "current_setting('ssl')='on' AND current_setting('ssl_min_protocol_version')='TLSv1.3' "
            "AND current_setting('listen_addresses')='127.0.0.1' AND NOT EXISTS "
            "(SELECT FROM pg_hba_file_rules WHERE error IS NOT NULL) FROM pg_authid WHERE rolname='deployment_admin'") != "t":
        raise Stop("Check deployment login retirement and database TLS policy")
