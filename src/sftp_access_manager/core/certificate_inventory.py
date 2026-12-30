"""Read-only deployment inventory. Only the runtime can supply endpoints."""
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from threading import Lock

from pydantic import BaseModel

SERVICES = ("Management HTTPS", "Database TLS")


class Certificate(BaseModel):
    service: str
    attempted_at: datetime
    expires_at: datetime | None


class CertificateInventory:
    def __init__(self, https: Callable[[], datetime], database: Callable[[], datetime]) -> None:
        self._sources = (https, database)
        self._lock = Lock()
        self._samples: list[Certificate] = []

    def observe(self) -> list[Certificate]:
        with self._lock:
            at = datetime.now(UTC)
            if self._samples and timedelta() <= at - self._samples[0].attempted_at < timedelta(minutes=1):
                return self._samples
            samples = []
            for name, source in zip(SERVICES, self._sources, strict=True):
                try:
                    expiry = source()
                except (OSError, ValueError, OverflowError):
                    expiry = None
                samples.append(Certificate(service=name, attempted_at=at, expires_at=expiry))
            self._samples = samples
            return samples
