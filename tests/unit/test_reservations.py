from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
from unittest.mock import Mock
from uuid import uuid4

import pytest
from sqlalchemy import create_engine

from sftp_access_manager.database.models import ManagedSftpRoot
from sftp_access_manager.database.models.ssh_key import KeyReservation
from sftp_access_manager.runtime.reservation_close import close
from sftp_access_manager.runtime.reservations import Ledger, difference, inventory, read_ledger, restore


NOW = datetime.now(UTC)
OLD = NOW - timedelta(minutes=5)
BACKUP = uuid4()
REGISTER = "c" * 64
BASE = Ledger(version="reservations-v1", backup_id=BACKUP, register_sha256=REGISTER, through=32,
              roots=["a", "b"], captured_at=OLD, digests=["a" * 64])


def digest(raw: bytes) -> str:
    return sha256(raw).hexdigest()


@pytest.mark.parametrize("case", ["digest", "backup", "register", "through", "time", "hex", "short",
                                  "unknown", "duplicate", "unsorted", "roots", "field", "naive"])
def test_invalid_ledger(case: str) -> None:
    data = BASE.model_dump(mode="json")
    data.update({
        "backup": {"backup_id": str(uuid4())}, "register": {"register_sha256": "d"*64},
        "through": {"through": 31}, "hex": {"digests": ["z"*64]}, "short": {"digests": ["ab"]},
        "unknown": {"secret": "invalid"}, "duplicate": {"digests": ["a"*64]*2},
        "unsorted": {"digests": ["f"*64, "a"*64]}, "roots": {"roots": ["a", "a"]},
        "naive": {"captured_at": NOW.replace(tzinfo=None).isoformat()},
    }.get(case, {}))
    raw = json.dumps(data).encode()
    if case == "field":
        raw = b'{"through":32,' + raw[1:]
    with pytest.raises(ValueError):
        read_ledger(raw, "0"*64 if case == "digest" else digest(raw), BACKUP, 32, REGISTER,
                    NOW if case == "time" else OLD, NOW, NOW)


def test_exact_inventory_and_extras() -> None:
    with create_engine("sqlite://").begin() as conn:
        ManagedSftpRoot.__table__.create(conn)
        KeyReservation.__table__.create(conn)
        for root in BASE.roots:
            conn.execute(ManagedSftpRoot.__table__.insert().values(id=root, path="/"+root))
        value, = difference(conn, BASE)
        conn.execute(KeyReservation.__table__.insert().values(digest=value))
        assert difference(conn, BASE) == []
        with pytest.raises(ValueError):
            difference(conn, BASE.model_copy(update={"roots": ["a"]}))
        conn.execute(KeyReservation.__table__.insert().values(digest=b"x"*32))
        with pytest.raises(ValueError):
            difference(conn, BASE)
        conn.execute(KeyReservation.__table__.insert().values(digest=b"x"))
        with pytest.raises(ValueError):
            inventory(conn)


def test_no_insert_without_isolation() -> None:
    conn = Mock()
    conn.scalar.return_value = False
    with pytest.raises(ValueError):
        restore(conn, BASE)
    assert conn.execute.call_count == 1
    assert str(conn.execute.call_args.args[0]).startswith("LOCK TABLE")


@pytest.mark.parametrize("case", ["ok", "missing", "gap", "duplicate", "root", "binding",
                                  "time", "before", "tamper", "evidence", "register"])
def test_offline_close(case: str) -> None:
    raw = (BASE.model_dump_json()+"\n").encode()
    entries = [dict(sequence=i, evidence_id=str(uuid4()), root_id="a", digest=d*64,
                    issued_at=NOW.isoformat()) for i, d in enumerate("bd", 1)]
    entries[1].update({
        "gap": {"sequence": 3}, "duplicate": {"digest": "a"*64}, "root": {"root_id": "c"},
        "time": {"issued_at": (NOW+timedelta(seconds=1)).isoformat()},
        "before": {"issued_at": (OLD-timedelta(seconds=1)).isoformat()},
        "evidence": {"evidence_id": entries[0]["evidence_id"]},
    }.get(case, {}))
    extra = json.dumps(dict(backup_id=str(BACKUP), base_sha256="bad" if case == "binding" else digest(raw),
                            closed_at=NOW.isoformat(), entries=entries)).encode()

    def run() -> Ledger:
        return close(raw, extra, base_digest=digest(raw), backup=BACKUP, through=32,
                     register="d"*64 if case == "register" else REGISTER, loss=NOW, closed_at=NOW, now=NOW,
                     supplement_digest="bad" if case == "tamper" else digest(extra),
                     count=3 if case == "missing" else 2)

    if case == "ok":
        assert run().digests == [d*64 for d in "abd"]
    else:
        with pytest.raises(ValueError):
            run()
