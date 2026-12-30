"""Close a protected reservation snapshot with an independently sequenced issuance log."""
import argparse
from datetime import UTC, datetime
from hashlib import sha256
import json
import sys
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from sftp_access_manager.runtime.recovery import unique_fields
from sftp_access_manager.runtime.reservations import Ledger, read_ledger


class Issuance(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    sequence: int = Field(gt=0)
    evidence_id: UUID
    root_id: str
    digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    issued_at: AwareDatetime


class Supplement(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    backup_id: UUID
    base_sha256: str
    closed_at: AwareDatetime
    entries: list[Issuance]


def close(base: bytes, supplement: bytes, *, base_digest: str, supplement_digest: str,
          backup: UUID, through: int, register: str, count: int, loss: datetime,
          closed_at: datetime, now: datetime) -> Ledger:
    if sha256(base).hexdigest() != base_digest or sha256(supplement).hexdigest() != supplement_digest:
        raise ValueError("Untrusted inputs")
    for raw in (base, supplement):
        json.loads(raw, object_pairs_hook=unique_fields)
    prior = Ledger.model_validate_json(base)
    changes = Supplement.model_validate_json(supplement)
    read_ledger(base, base_digest, backup, prior.through, prior.register_sha256,
                prior.captured_at, prior.captured_at, now)
    if (changes.backup_id != backup or changes.base_sha256 != base_digest
            or changes.closed_at != closed_at or not prior.captured_at <= loss <= closed_at
            or through < prior.through or (through == prior.through and register != prior.register_sha256)
            or len(changes.entries) != count or len({e.evidence_id for e in changes.entries}) != count):
        raise ValueError("Incomplete closing evidence")
    values = set(prior.digests)
    for index, entry in enumerate(changes.entries, 1):
        if (entry.sequence != index or entry.root_id not in prior.roots or entry.digest in values
                or not prior.captured_at <= entry.issued_at <= closed_at):
            raise ValueError("Invalid issuance")
        values.add(entry.digest)
    result = Ledger(version="reservations-v1", backup_id=backup, through=through,
                    register_sha256=register, captured_at=closed_at, roots=prior.roots, digests=sorted(values))
    encoded = result.model_dump_json().encode()
    return read_ledger(encoded, sha256(encoded).hexdigest(), backup, through, register, loss, closed_at, now)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-sha256", required=True)
    parser.add_argument("--supplement-sha256", required=True)
    parser.add_argument("--backup", required=True, type=UUID)
    parser.add_argument("--through", required=True, type=int)
    parser.add_argument("--register-sha256", required=True)
    parser.add_argument("--count", required=True, type=int)
    parser.add_argument("--loss", required=True, type=datetime.fromisoformat)
    parser.add_argument("--closed-at", required=True, type=datetime.fromisoformat)
    args = parser.parse_args()
    try:
        base = sys.stdin.buffer.readline()
        result = close(base, sys.stdin.buffer.read(), base_digest=args.base_sha256,
                       supplement_digest=args.supplement_sha256, backup=args.backup,
                       through=args.through, register=args.register_sha256, count=args.count,
                       loss=args.loss, closed_at=args.closed_at, now=datetime.now(UTC))
    except Exception:
        print('{"state":"hold"}', file=sys.stderr)
        return 2
    print(result.model_dump_json())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
