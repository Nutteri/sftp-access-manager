"""Inject a known actor only in the existing operational authorization suites."""
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from sqlalchemy.orm import Session

from sftp_access_manager.api.app import create_app as build
from sftp_access_manager.api.dependencies import get_current_principal, request_session
from sftp_access_manager.database.models import Principal
from sftp_access_manager.database.repositories import PrincipalRepository

DEVELOPMENT_PRINCIPAL_HEADER = "X-SFTP-Principal"


def resolve(session: Session = request_session,
            username: str = Header("", alias=DEVELOPMENT_PRINCIPAL_HEADER)) -> Principal:
    principal = PrincipalRepository(session).get_by_username(username)
    if not principal:
        raise HTTPException(401, "Unknown test actor")
    if not principal.is_active:
        raise HTTPException(403, "Inactive test actor")
    return principal


def create_app(**kwargs: Any) -> FastAPI:
    app = build(**kwargs)
    app.dependency_overrides[get_current_principal] = resolve
    return app
