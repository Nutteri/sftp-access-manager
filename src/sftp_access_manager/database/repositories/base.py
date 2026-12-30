"""Repository support helpers."""

from __future__ import annotations

from sqlalchemy.orm import Session


class Repository:
    """Base repository holding a SQLAlchemy session."""

    def __init__(self, session: Session) -> None:
        self.session = session
