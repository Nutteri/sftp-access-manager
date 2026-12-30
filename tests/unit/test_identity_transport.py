"""Exercise the deployed HTTP policy with production dependencies."""
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.api.app import create_app
from sftp_access_manager.config.settings import Settings
from tests.unit.test_admin_management_api import TEMP, factory, login

ORIGIN = "https://testserver"


def test_public_surface(factory: sessionmaker[Session]) -> None:
    app = create_app(session_factory=factory, settings=Settings(public_origin=ORIGIN))
    client = TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN})
    assert client.get("/health").status_code == 200
    for path in ("/docs", "/openapi.json", "/redoc"):
        assert client.get(path).status_code == 404
    for route in app.routes:
        if route.path in {"/health", "/auth/login"}:
            continue
        path = re.sub(r"{[^}]+}", "00000000-0000-0000-0000-000000000001", route.path)
        for method in route.methods:
            result = client.request(method, path, headers={"X-SFTP-Principal": "bootstrap"})
            assert result.status_code == 401, (method, path, result.text)
            assert result.headers["cache-control"] == "no-store"


def test_origin_and_replaced_session(factory: sessionmaker[Session]) -> None:
    app = create_app(session_factory=factory, settings=Settings(public_origin=ORIGIN))
    client = TestClient(app, base_url=ORIGIN, headers={"X-SFTP-Login": "1"})
    assert client.get("http://testserver/health").status_code == 403
    assert client.get("https://elsewhere/health").status_code == 403
    for headers in ({}, {"Origin": "https://elsewhere"}, {"Origin": ORIGIN, "Sec-Fetch-Site": "cross-site"}):
        assert client.post("/auth/login", headers=headers).status_code == 403
    client.headers["Origin"] = ORIGIN
    old = login(client, "bootstrap", TEMP)["csrf_token"]
    login(client, "bootstrap", TEMP)
    assert client.get("/auth/session", headers={"X-CSRF-Token": old}).status_code == 403
    assert client.get("/auth/session").status_code == 200


@pytest.mark.parametrize("origin", ["", "http://host", "https://host/", "https://x@y", "https://host/path"])
def test_invalid_origin(origin: str, factory: sessionmaker[Session]) -> None:
    with pytest.raises(ValueError):
        create_app(session_factory=factory, settings=Settings(public_origin=origin))
