"""FastAPI database startup validation tests."""

from __future__ import annotations

import asyncio

import pytest
from fastapi import FastAPI
from sqlalchemy.orm import sessionmaker

from sftp_access_manager.api import app as app_module
from sftp_access_manager.config.settings import Settings


def test_app_validates_app_created_database_engine_on_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_engine = object()
    validated: dict[str, object] = {}

    def fake_build_engine_from_settings(settings: Settings) -> object:
        validated["engine_settings"] = settings
        return fake_engine

    def fake_validate_database_startup(engine: object, settings: Settings) -> None:
        validated["engine"] = engine
        validated["validation_settings"] = settings

    monkeypatch.setattr(app_module, "build_engine_from_settings", fake_build_engine_from_settings)
    monkeypatch.setattr(app_module, "validate_database_startup", fake_validate_database_startup)

    settings = Settings(database_url="postgresql+psycopg://app:secret@db.example/sftp_access_manager")
    application = app_module.create_app(settings=settings)
    asyncio.run(run_lifespan(application))

    assert validated["engine"] is fake_engine
    assert validated["engine_settings"] is settings
    assert validated["validation_settings"] is settings


def test_app_skips_startup_validation_for_injected_session_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_validate_database_startup(engine: object, settings: Settings) -> None:
        raise AssertionError("injected test session factories must not trigger startup database validation")

    monkeypatch.setattr(app_module, "validate_database_startup", fail_validate_database_startup)

    application = app_module.create_app(session_factory=sessionmaker())
    asyncio.run(run_lifespan(application))


async def run_lifespan(application: FastAPI) -> None:
    """Run the app lifespan context without creating a TestClient."""
    async with application.router.lifespan_context(application):
        pass
