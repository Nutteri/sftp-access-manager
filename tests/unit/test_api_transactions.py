"""Regression fences for synchronous database routes and transaction cleanup."""
from inspect import iscoroutinefunction, isgeneratorfunction

from fastapi import Request
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import event
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.api.app import create_app
from sftp_access_manager.api.dependencies import get_session, request_session
from tests.unit.test_admin_management_api import factory


def test_database_handlers_stay_off_loop(factory: sessionmaker[Session]) -> None:
    app = create_app(session_factory=factory)
    assert isgeneratorfunction(get_session)
    for route in app.routes:
        if isinstance(route, APIRoute) and route.path != "/health":
            assert not iscoroutinefunction(route.endpoint), route.path


@pytest.mark.parametrize("code", ["55P03", "40P01", "40001", "08006"])
def test_commit_failure_precedes_success_response(factory: sessionmaker[Session], code: str) -> None:
    app = create_app(session_factory=factory)
    rolled_back: list[bool] = []

    class Failure(Exception):
        sqlstate = code

    def fail(session: Session) -> None:
        raise OperationalError("sensitive statement", {}, Failure("sensitive details"))

    @app.get("/probe")
    def probe(request: Request, db: Session = request_session, same: Session = request_session) -> str:
        assert db is same
        request.state.login = True
        db.begin()
        event.listen(db, "before_commit", fail)
        event.listen(db, "after_transaction_end", lambda *_: rolled_back.append(True))
        return "unexpected success"

    result = TestClient(app, raise_server_exceptions=False).get("/probe")
    assert result.status_code == (500 if code == "08006" else 503)
    assert rolled_back == [True]
    assert "sensitive" not in result.text
