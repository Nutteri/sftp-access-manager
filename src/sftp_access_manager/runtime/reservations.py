"""Preserve deployment-wide key reservations. Only isolated restores may add missing digests."""
import argparse
from datetime import UTC, datetime
from hashlib import sha256
import json
import sys
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import Connection, create_engine, select, text

from sftp_access_manager.database.models import ManagedSftpRoot
from sftp_access_manager.database.models.ssh_key import KeyReservation
from sftp_access_manager.runtime.recovery import check_close, unique_fields


class Ledger(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    version: Literal["reservations-v1"]
    backup_id: UUID
    through: int = Field(ge=0)
    register_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    captured_at: AwareDatetime
    roots: list[str] = Field(min_length=1)
    digests: list[str]


def read_ledger(raw: bytes, digest: str, backup: UUID, through: int, register: str,
                loss: datetime, closed_at: datetime, now: datetime) -> Ledger:
    if sha256(raw).hexdigest() != digest:
        raise ValueError("Untrusted reservation file")
    json.loads(raw, object_pairs_hook=unique_fields)
    result = Ledger.model_validate_json(raw)
    check_close(loss, closed_at, now)
    if (result.backup_id != backup or result.through != through or result.register_sha256 != register
            or not loss <= result.captured_at <= closed_at
            or result.roots != sorted(set(result.roots)) or not all(result.roots)
            or result.digests != sorted(set(result.digests))
            or any(len(d) != 64 or bytes.fromhex(d).hex() != d for d in result.digests)):
        raise ValueError("Inconsistent reservation evidence")
    return result


def inventory(conn: Connection) -> tuple[list[str], list[str]]:
    roots = sorted(conn.scalars(select(ManagedSftpRoot.id)))
    values = sorted(bytes(d).hex() for d in conn.scalars(select(KeyReservation.digest)))
    if not roots or any(len(d) != 64 for d in values):
        raise ValueError("Invalid source inventory")
    return roots, values


def capture(conn: Connection, backup: UUID, through: int, register: str) -> Ledger:
    at = conn.scalar(text("SELECT transaction_timestamp()"))
    roots, values = inventory(conn)
    return Ledger(version="reservations-v1", backup_id=backup, through=through,
                  register_sha256=register, captured_at=at, roots=roots, digests=values)


def difference(conn: Connection, ledger: Ledger) -> list[bytes]:
    roots, existing = inventory(conn)
    if roots != ledger.roots or not set(existing).issubset(ledger.digests):
        raise ValueError("Wrong deployment or unexplained reservations")
    return [bytes.fromhex(value) for value in sorted(set(ledger.digests).difference(existing))]


def restore(conn: Connection, ledger: Ledger) -> int:
    # Never point the writer at a serving cluster. The operator must also isolate the host.
    conn.execute(text("LOCK TABLE sftp_access_manager.key_reservations IN EXCLUSIVE MODE NOWAIT"))
    if not conn.scalar(text("""
        SELECT current_setting('listen_addresses') = '' AND inet_server_addr() IS NULL
        AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database()
                        AND pid<>pg_backend_pid() AND backend_type='client backend')
        AND NOT EXISTS (SELECT FROM sftp_access_manager.login_sessions)
        AND NOT EXISTS (SELECT FROM sftp_access_manager.portal_credentials WHERE sealed IS NOT NULL)
        AND NOT EXISTS (SELECT FROM sftp_access_manager.jobs
                        WHERE status NOT IN ('succeeded','cancelled','rejected','retired'))
        AND NOT EXISTS (SELECT FROM sftp_access_manager.job_actions
                        WHERE apply_status NOT IN ('applied','cancelled','rejected','retired'))
        AND NOT EXISTS (SELECT FROM sftp_access_manager.execution_attempts WHERE outcome IS NULL)
        AND NOT EXISTS (SELECT FROM sftp_access_manager.worker_slots WHERE token IS NOT NULL
                        OR claimed_at IS NOT NULL OR action_id IS NOT NULL OR action_hash IS NOT NULL)
    """)):
        raise ValueError("Restore is not quarantined")
    missing = difference(conn, ledger)
    if missing:
        conn.execute(KeyReservation.__table__.insert(), [{"digest": d} for d in missing])
    if difference(conn, ledger):
        raise ValueError("Incomplete reservation replay")
    return len(missing)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("capture", "check", "restore-isolated"))
    parser.add_argument("--backup", required=True, type=UUID)
    parser.add_argument("--through", required=True, type=int)
    parser.add_argument("--register-sha256", required=True)
    parser.add_argument("--ledger-sha256")
    parser.add_argument("--loss", type=datetime.fromisoformat)
    parser.add_argument("--closed-at", type=datetime.fromisoformat)
    args = parser.parse_args()
    try:
        if args.mode != "capture":
            ledger = read_ledger(sys.stdin.buffer.read(), args.ledger_sha256, args.backup,
                                 args.through, args.register_sha256, args.loss, args.closed_at, datetime.now(UTC))
        engine = create_engine("postgresql+psycopg:///", hide_parameters=True,
                               connect_args={"options": "-csearch_path=pg_catalog,sftp_access_manager"})
        try:
            with engine.begin() as conn:
                writing = args.mode == "restore-isolated"
                if not writing:
                    conn.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
                if not conn.scalar(text("SELECT inet_server_addr() IS NULL")):
                    raise ValueError("Local operator socket required")
                if args.mode == "capture":
                    ledger = capture(conn, args.backup, args.through, args.register_sha256)
                    output = ledger.model_dump_json()
                    status = 0
                elif writing:
                    output = json.dumps({"state": "requires_recheck", "inserted": restore(conn, ledger)})
                    status = 0
                else:
                    count = len(difference(conn, ledger))
                    output = json.dumps({"state": "hold" if count else "requires_host_review", "missing": count})
                    status = int(bool(count))
        finally:
            engine.dispose()
    except Exception:
        print('{"state":"hold","reservations_verified":false}', file=sys.stderr)
        return 2
    print(output)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
