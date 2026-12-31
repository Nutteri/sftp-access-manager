"""Alembic migration readiness tests."""

from __future__ import annotations

from io import StringIO
import importlib
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def migration_config(database_path: Path) -> Config:
    """Return Alembic configuration for one disposable SQLite database."""
    config = Config(PROJECT_ROOT / "alembic.ini")
    config.set_main_option(
        "script_location",
        str(PROJECT_ROOT / "src" / "sftp_access_manager" / "database" / "migrations"),
    )
    config.set_main_option("prepend_sys_path", str(PROJECT_ROOT / "src"))
    config.set_main_option("sqlalchemy.url", f"sqlite:///{database_path}")
    return config


def postgres_offline_migration_config() -> Config:
    """Return Alembic configuration for PostgreSQL offline SQL generation."""
    config = Config(PROJECT_ROOT / "alembic.ini")
    config.set_main_option(
        "script_location",
        str(PROJECT_ROOT / "src" / "sftp_access_manager" / "database" / "migrations"),
    )
    config.set_main_option("prepend_sys_path", str(PROJECT_ROOT / "src"))
    config.set_main_option("sqlalchemy.url", "postgresql+psycopg://unused:unused@db.example/sftp_access_manager")
    config.output_buffer = StringIO()
    return config


def test_rbac_migration_chain_has_expected_head(tmp_path: Path) -> None:
    config = migration_config(tmp_path / "chain.db")
    scripts = ScriptDirectory.from_config(config)
    head = scripts.get_current_head()

    assert head == "0026_execution_finality"
    assert scripts.get_revision(head).down_revision == "0025_dedicated_target"
    assert scripts.get_revision("0025_dedicated_target").down_revision == "0024_login_protection"
    assert scripts.get_revision("0024_login_protection").down_revision == "0023_directory_identity"
    assert scripts.get_revision("0023_directory_identity").down_revision == "0022_key_provisioning"
    assert scripts.get_revision("0022_key_provisioning").down_revision == "0021_enrollment_revision"
    assert scripts.get_revision("0021_enrollment_revision").down_revision == "0020_findings"
    assert scripts.get_revision("0020_findings").down_revision == "0019_health"
    assert scripts.get_revision("0019_health").down_revision == "0018_resource_ownership"
    assert scripts.get_revision("0018_resource_ownership").down_revision == "0017_admin_permissions"
    assert scripts.get_revision("0017_admin_permissions").down_revision == "0016_onboarding_jobs"
    assert scripts.get_revision("0016_onboarding_jobs").down_revision == "0015_access_requests"
    assert scripts.get_revision("0015_access_requests").down_revision == "0014_folder_lifecycle"
    assert scripts.get_revision("0014_folder_lifecycle").down_revision == "0013_role_lifecycle"
    assert scripts.get_revision("0013_role_lifecycle").down_revision == "0012_worker_slots"
    assert scripts.get_revision("0012_worker_slots").down_revision == "0011_portal_keys"
    assert scripts.get_revision("0011_portal_keys").down_revision == "0010_entitlements"
    assert scripts.get_revision("0010_entitlements").down_revision == "0009_human_identities"
    assert scripts.get_revision("0009_human_identities").down_revision == "0008_grant_expiry"
    assert scripts.get_revision("0008_grant_expiry").down_revision == "0007_grant_lifecycle"
    assert scripts.get_revision("0007_grant_lifecycle").down_revision == "0006_user_lifecycle"
    assert scripts.get_revision("0006_user_lifecycle").down_revision == "0005_postgres_schema_privs"
    assert scripts.get_revision("0005_postgres_schema_privs").down_revision == "0004_managed_sftp_roots"
    assert scripts.get_revision("0004_managed_sftp_roots").down_revision == "0003_administrative_rbac"
    assert scripts.get_revision("0003_administrative_rbac").down_revision == "0002_job_action_review_metadata"
    assert scripts.get_revision("0002_job_action_review_metadata").down_revision == "0001_initial"


def test_fresh_database_migrates_to_rbac_head_without_metadata_diff(tmp_path: Path) -> None:
    database_path = tmp_path / "fresh.db"
    config = migration_config(database_path)

    command.upgrade(config, "head")

    inspector = inspect(create_engine(f"sqlite:///{database_path}"))
    assert {
        "principals",
        "administrative_roles",
        "administrative_permissions",
        "administrative_scopes",
        "administrative_role_permissions",
        "administrative_role_assignments",
    } <= set(inspector.get_table_names())
    assert {"resource_type", "resource_scope", "resource_id", "managed_root"} <= {
        column["name"] for column in inspector.get_columns("job_actions")
    }
    assert "sftp_root_folder_id" in {column["name"] for column in inspector.get_columns("users")}
    command.check(config)


def test_existing_grants_remain_enabled_and_downgrade_protects_disabled_grants(tmp_path: Path) -> None:
    database = tmp_path / "grants.db"
    config = migration_config(database)
    command.upgrade(config, "0006_user_lifecycle")
    engine = create_engine(f"sqlite:///{database}")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO permission_grants (id, role_id, folder_id, permission, recursive, created_at, updated_at) "
            "VALUES ('g', 'r', 'f', 'read', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
        )
    command.upgrade(config, "head")
    with engine.begin() as connection:
        assert connection.exec_driver_sql("SELECT enabled FROM permission_grants").scalar_one() == 1
        connection.exec_driver_sql("UPDATE permission_grants SET enabled = 0")
    with pytest.raises(RuntimeError, match="reactivation"):
        command.downgrade(config, "0006_user_lifecycle")


def test_existing_users_migrate_without_changing_access(tmp_path: Path) -> None:
    database = tmp_path / "existing.db"
    config = migration_config(database)
    command.upgrade(config, "0005_postgres_schema_privs")
    engine = create_engine(f"sqlite:///{database}")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO users (id, username, enabled, created_at, updated_at) "
            "VALUES ('alice-id', 'alice', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
        )
    command.upgrade(config, "head")
    with engine.connect() as connection:
        row = connection.exec_driver_sql(
            "SELECT username, enabled, suspended, expires_on, contact_email FROM users"
        ).one()
        assert tuple(row) == ("alice", 1, 0, None, None)


def test_postgresql_offline_upgrade_initializes_application_schema_and_policy() -> None:
    config = postgres_offline_migration_config()

    command.upgrade(config, "head", sql=True)

    sql = config.output_buffer.getvalue()
    assert 'CREATE SCHEMA IF NOT EXISTS "sftp_access_manager"' in sql
    assert 'SET search_path TO "sftp_access_manager", pg_catalog' in sql
    assert 'ALTER SCHEMA "sftp_access_manager" OWNER TO "sftp_access_manager_owner"' in sql
    assert "ALTER %s %I.%I OWNER TO %I" in sql
    assert 'GRANT USAGE, CREATE ON SCHEMA "sftp_access_manager" TO "sftp_access_manager_migration"' in sql
    assert 'GRANT USAGE ON SCHEMA "sftp_access_manager" TO "sftp_access_manager_app"' in sql
    assert (
        'ALTER DEFAULT PRIVILEGES FOR ROLE "sftp_access_manager_migration" IN SCHEMA "sftp_access_manager"'
        in sql
    )
    assert 'ALTER ROLE "sftp_access_manager_app" SET search_path = "sftp_access_manager", pg_catalog' in sql
    assert "CREATE TABLE sftp_access_manager.alembic_version" in sql


def test_postgresql_privilege_statement_helper_validates_identifiers() -> None:
    migration = importlib.import_module(
        "sftp_access_manager.database.migrations.versions.0005_postgresql_schema_privileges"
    )

    statements = migration.postgresql_privilege_statements(
        schema="sftp_access_manager",
        roles=migration.PostgreSQLRoleConfig(),
    )

    assert statements[-1] == (
        'ALTER ROLE "sftp_access_manager_app" SET search_path = "sftp_access_manager", pg_catalog'
    )
    assert any("ALTER %s %I.%I OWNER TO %I" in statement for statement in statements)
    try:
        migration.postgresql_privilege_statements(
            schema='bad";drop schema public;--',
            roles=migration.PostgreSQLRoleConfig(),
        )
    except ValueError as error:
        assert "invalid PostgreSQL identifier" in str(error)
    else:
        raise AssertionError("invalid PostgreSQL identifiers must be rejected")


def test_m1_upgrade_grants_human_management_only_to_system_admin(tmp_path: Path) -> None:
    database = tmp_path / "m1.db"
    config = migration_config(database)
    command.upgrade(config, "0009_human_identities")
    engine = create_engine(f"sqlite:///{database}")
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO administrative_roles (id,name,is_system_role,is_active,created_at,updated_at) VALUES "
            "('admin','platform_admin',1,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP),"
            "('other','auditor',1,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)")
    command.upgrade(config, "0016_onboarding_jobs")
    with engine.connect() as conn:
        assert set(conn.exec_driver_sql(
            "SELECT rp.role_id, p.name FROM administrative_role_permissions rp "
            "JOIN administrative_permissions p ON rp.permission_id=p.id"
        )) == {("admin", "human.manage"), ("admin", "entitlement.manage")}
    engine.dispose()


def test_key_reservations_survive_removal(tmp_path: Path) -> None:
    from base64 import b64decode
    from hashlib import sha256
    database = tmp_path / "import.db"
    config = migration_config(database)
    command.upgrade(config, "0021_enrollment_revision")
    engine = create_engine(f"sqlite:///{database}")
    from tests.integration.test_key_import import public
    key = public()
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO users (username,id,enabled,created_at,updated_at) "
            "VALUES ('alice','u',1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)")
        conn.exec_driver_sql(
            "INSERT INTO inbound_authorized_keys (id,user_id,public_key,fingerprint,enabled,created_at,updated_at) "
            "VALUES ('k','u',?,'untrusted',0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)", (key + " comment",))
    command.upgrade(config, "head")
    with engine.begin() as conn:
        conn.exec_driver_sql("DELETE FROM inbound_authorized_keys WHERE id='k'")
        digest = conn.exec_driver_sql("SELECT digest FROM key_reservations").scalar_one()
        assert digest == sha256(b64decode(key.split()[1])).digest()
    with pytest.raises(RuntimeError, match="reservations"):
        command.downgrade(config, "0021_enrollment_revision")
    engine.dispose()


def test_empty_provisioning_downgrade_and_reinstall(tmp_path: Path) -> None:
    config = migration_config(tmp_path / "empty.db")
    command.upgrade(config, "head")
    command.downgrade(config, "0021_enrollment_revision")
    command.upgrade(config, "head")
    command.check(config)
