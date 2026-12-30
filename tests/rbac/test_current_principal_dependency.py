"""Tests for rejection of header impersonation."""

from collections.abc import Iterator
import asyncio

import httpx
import pytest
from fastapi import Depends, FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sftp_access_manager.api.dependencies import get_current_principal
from sftp_access_manager.database.base import Base
from sftp_access_manager.database.models import Principal
from sftp_access_manager.database.repositories import PrincipalRepository


@pytest.fixture()
def session_factory() -> Iterator[sessionmaker[Session]]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    engine.dispose()


@pytest.fixture()
def app(session_factory: sessionmaker[Session]) -> FastAPI:
    test_app = FastAPI()
    test_app.state.session_factory = session_factory

    @test_app.get("/whoami")
    async def whoami(principal: Principal = Depends(get_current_principal)) -> dict[str, str]:
        return {
            "id": principal.id,
            "username": principal.username,
            "principal_type": principal.principal_type.value,
        }

    return test_app


def request(app: FastAPI, *, principal: str | None = None) -> httpx.Response:
    async def send() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        headers = {}
        if principal is not None:
            headers["X-SFTP-Principal"] = principal
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.get("/whoami", headers=headers)

    return asyncio.run(send())


def create_principal(
    session_factory: sessionmaker[Session],
    *,
    username: str,
    principal_type: str,
    is_active: bool = True,
) -> Principal:
    with session_factory() as session:
        principal = PrincipalRepository(session).create(
            principal_type=principal_type,
            username=username,
            is_active=is_active,
        )
        principal_id = principal.id
        session.commit()
    with session_factory() as session:
        reloaded = PrincipalRepository(session).get(principal_id)
        assert reloaded is not None
        return reloaded


@pytest.mark.parametrize("kind", ["administrative_user", "superuser", "end_user"])
def test_headers_cannot_authenticate(app: FastAPI, session_factory: sessionmaker[Session], kind: str) -> None:
    create_principal(session_factory, username="alice", principal_type=kind)
    assert request(app, principal="alice").status_code == 401
    assert request(app).status_code == 401
