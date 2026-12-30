"""Database steps for a dedicated installation. Never reset existing login passwords."""
from argparse import Namespace
from collections.abc import Mapping

from alembic import command
from alembic.config import Config
from psycopg import sql
from sqlalchemy import Connection, Engine, text
from sqlalchemy.orm import Session

from sftp_access_manager.identity.provisioning import install

ROLES = ("sftpm_api", "sftpm_worker", "sftpm_scheduler")
SCRIPTS = ("runtime-roles.sql", "worker-grants.sql", "scheduler-grants.sql")


# Revision 0005 expects three distinct principals. Keep them separate from live logins.
SCHEMA_ROLES = {"owner_role": "sftpm_schema_owner", "migration_role": "sftpm_migrator",
                "runtime_role": "sftpm_legacy"}


def prepare_schema_roles(connection: Connection, *, resume: bool) -> None:
    rows = connection.execute(text(
        "SELECT rolname, rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR "
        "rolreplication OR rolbypassrls OR EXISTS (SELECT 1 FROM pg_auth_members "
        "WHERE member = r.oid OR roleid = r.oid) AS unsafe "
        "FROM pg_roles AS r WHERE rolname = ANY(:roles)"
    ), {"roles": list(SCHEMA_ROLES.values())}).all()
    if rows:
        if not resume or len(rows) != len(SCHEMA_ROLES) or any(row.unsafe for row in rows):
            raise ValueError("Database schema role collision")
        return
    connection.exec_driver_sql("CREATE ROLE sftpm_schema_owner NOLOGIN NOINHERIT")
    connection.exec_driver_sql("CREATE ROLE sftpm_migrator NOLOGIN NOINHERIT")
    connection.exec_driver_sql("CREATE ROLE sftpm_legacy NOLOGIN NOINHERIT")


def migrate(url: str) -> None:
    config = Config(cmd_opts=Namespace(x=[f'{key}={value}' for key, value in SCHEMA_ROLES.items()]))
    config.set_main_option("script_location", "sftp_access_manager.database:migrations")
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    command.upgrade(config, "head")


def roles_exist(connection: Connection) -> bool:
    rows = connection.execute(text(
        "SELECT rolname, rolcanlogin AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR "
        "rolreplication OR rolbypassrls OR rolinherit OR EXISTS "
        "(SELECT 1 FROM pg_auth_members WHERE member = r.oid)) AS restricted "
        "FROM pg_roles AS r WHERE rolname = ANY(:roles)"
    ), {"roles": list(ROLES)}).all()
    if rows and (len(rows) != len(ROLES) or not all(row.restricted for row in rows)):
        raise ValueError("Partial or unsafe runtime role set")
    return bool(rows)


def finalize_ownership(connection: Connection) -> None:
    """Only on a new, dedicated installation after the last migration."""
    connection.execute(text("""
        DO $ownership$
        DECLARE item record;
        BEGIN
            IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'sftp_access_manager'
                           AND nspowner = 'sftpm_schema_owner'::regrole)
               OR EXISTS (SELECT FROM pg_roles WHERE rolname = 'sftpm_schema_owner'
                          AND (rolcanlogin OR rolsuper)) THEN
                RAISE EXCEPTION 'Unexpected application schema owner';
            END IF;
            FOR item IN SELECT relname, relkind, relowner FROM pg_class
                        WHERE relnamespace = 'sftp_access_manager'::regnamespace
                          AND relkind IN ('r','p','S','v','m','f')
                        ORDER BY relkind = 'S'
            LOOP
                IF item.relowner = 'sftpm_schema_owner'::regrole THEN CONTINUE; END IF;
                IF item.relowner <> current_user::regrole OR item.relkind NOT IN ('r','p','S') THEN
                    RAISE EXCEPTION 'Unexpected migration object';
                END IF;
                EXECUTE format('ALTER %s sftp_access_manager.%I OWNER TO sftpm_schema_owner',
                               CASE WHEN item.relkind = 'S' THEN 'SEQUENCE' ELSE 'TABLE' END, item.relname);
            END LOOP;
        END
        $ownership$
    """))


def verify_retirement(connection: Connection, installer: str) -> None:
    """Commission only when the temporary installer can no longer sign in."""
    if connection.scalar(text("""
        SELECT EXISTS (
            SELECT FROM pg_roles WHERE rolname=:installer AND
                (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
            UNION ALL SELECT FROM pg_stat_activity WHERE usename=:installer
        )
    """), {"installer": installer}):
        raise ValueError("Retire the dedicated deployment login before activating services")


def grant_connections(connection: Connection) -> None:
    driver = connection.connection.driver_connection
    database = sql.Identifier(connection.scalar(text("SELECT current_database()")))
    with driver.cursor() as cursor:
        cursor.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO sftpm_api, sftpm_worker, sftpm_scheduler")
                       .format(database))


def create_logins(connection: Connection, scripts: Mapping[str, str], passwords: Mapping[str, str]) -> None:
    if roles_exist(connection):
        raise ValueError("Refusing to replace existing database logins")
    for name in SCRIPTS:
        connection.exec_driver_sql(scripts[name])
    driver = connection.connection.driver_connection
    for role in ROLES:
        verifier = driver.pgconn.encrypt_password(passwords[role].encode(), role.encode(), b"scram-sha-256")
        statement = sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(verifier.decode()))
        with driver.cursor() as cursor:
            cursor.execute(statement)


def initialize(engine: Engine, roots: tuple[str, ...], temporary: str, scripts: Mapping[str, str],
               passwords: Mapping[str, str], *, existing: bool) -> None:
    with engine.begin() as connection:
        connection.exec_driver_sql("SET LOCAL search_path = sftp_access_manager, pg_catalog")
        if existing != roles_exist(connection):
            raise ValueError("Runtime roles changed during installation")
        if not existing:
            finalize_ownership(connection)
            create_logins(connection, scripts, passwords)
            grant_connections(connection)
        with Session(connection, join_transaction_mode="rollback_only") as db:
            install(db, roots, "superuser", temporary)
            db.commit()
