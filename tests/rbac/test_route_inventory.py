"""Tests for complete FastAPI administrative RBAC route coverage."""

from __future__ import annotations

import ast
import inspect
from pathlib import Path
from textwrap import dedent
from typing import Any, Callable

from fastapi import FastAPI
from fastapi.routing import APIRoute
from sqlalchemy.orm import sessionmaker

from sftp_access_manager.api.app import create_app
from sftp_access_manager.api.dependencies import get_current_principal
from sftp_access_manager.api.rbac_route_inventory import (
    DEFERRED_ROUTES,
    RBAC_ROUTE_INVENTORY,
    RbacRouteInventoryEntry,
    RouteClassification,
)
from sftp_access_manager.rbac.permissions import KNOWN_PERMISSIONS

PROJECT_ROOT = Path(__file__).resolve().parents[2]
RBAC_ROUTE_INVENTORY_DOC = PROJECT_ROOT / "docs" / "rbac_route_inventory.md"
AUTHORIZED_GATE_NAMES = {
    "authorization_service",
    "create_and_execute_policy_job",
    "require_job_action_approval",
    "require_job_action_read",
    "require_job_read",
    "require_permission_scope",
    "require_permission_scopes",
    "require_user_permission_scope",
}
EXPECTED_PUBLIC_ROUTE_KEYS = {
    ("POST", "/auth/login", "login"),
    ("GET", "/docs", "swagger_ui_html"),
    ("HEAD", "/docs", "swagger_ui_html"),
    ("GET", "/docs/oauth2-redirect", "swagger_ui_redirect"),
    ("HEAD", "/docs/oauth2-redirect", "swagger_ui_redirect"),
    ("GET", "/health", "health"),
    ("GET", "/openapi.json", "openapi"),
    ("HEAD", "/openapi.json", "openapi"),
    ("GET", "/redoc", "redoc_html"),
    ("HEAD", "/redoc", "redoc_html"),
}


def test_live_fastapi_routes_exactly_match_inventory() -> None:
    """Fail when a route is added, removed, or changed without classification."""
    assert live_route_keys() == inventory_route_keys()


def test_route_inventory_has_no_duplicate_entries() -> None:
    """Require exactly one classification for every method, path, and handler."""
    keys = [route_key(entry) for entry in RBAC_ROUTE_INVENTORY]

    assert len(keys) == len(set(keys))


def test_protected_route_permissions_are_known() -> None:
    """Fail when an inventoried protected route names an unknown permission."""
    for entry in RBAC_ROUTE_INVENTORY:
        if entry.classification is RouteClassification.PROTECTED:
            assert entry.permissions, entry
            assert set(entry.permissions).issubset(KNOWN_PERMISSIONS), entry
        else:
            assert entry.permissions == (), entry


def test_public_and_deferred_routes_are_explicitly_classified() -> None:
    """Keep public and deferred exposure intentional and reviewable."""
    public_route_keys = {
        route_key(entry)
        for entry in RBAC_ROUTE_INVENTORY
        if entry.classification is RouteClassification.INTENTIONALLY_PUBLIC
    }

    assert public_route_keys == EXPECTED_PUBLIC_ROUTE_KEYS
    assert DEFERRED_ROUTES == ()


def test_protected_application_routes_resolve_current_principal() -> None:
    """Require every protected FastAPI application route to resolve a principal."""
    inventory = {route_key(entry): entry for entry in RBAC_ROUTE_INVENTORY}
    for route in application().routes:
        if not isinstance(route, APIRoute):
            continue
        for method in route.methods:
            entry = inventory[(method, route.path, route.name)]
            if entry.classification is RouteClassification.PROTECTED:
                assert get_current_principal in dependency_calls(route), entry
            elif entry.classification is RouteClassification.IDENTITY:
                from sftp_access_manager.api.dependencies import authenticated, superuser
                if route.path.startswith("/api/portal/"):
                    from sftp_access_manager.api.portal import portal_actor
                    assert portal_actor in dependency_calls(route), entry
                assert (superuser if route.path.startswith("/identity/") else authenticated) in dependency_calls(route)


def test_protected_application_routes_reach_centralized_authorization_gate() -> None:
    """Prevent principal-only routes that accidentally omit authorization."""
    inventory = {route_key(entry): entry for entry in RBAC_ROUTE_INVENTORY}
    for route in application().routes:
        if not isinstance(route, APIRoute):
            continue
        for method in route.methods:
            entry = inventory[(method, route.path, route.name)]
            if entry.classification is RouteClassification.PROTECTED:
                from sftp_access_manager.api.access_requests import authorized
                if authorized in dependency_calls(route):
                    assert "require_permission_scope" in called_names(authorized), entry
                else:
                    assert called_names(route.endpoint) & AUTHORIZED_GATE_NAMES, entry


def test_documented_inventory_contains_every_route_and_permission() -> None:
    """Keep the reviewed documentation synchronized with the canonical inventory."""
    document = RBAC_ROUTE_INVENTORY_DOC.read_text(encoding="utf-8")

    for entry in RBAC_ROUTE_INVENTORY:
        assert entry.path in document, entry
        for permission in entry.permissions:
            assert f"`{permission}`" in document, entry


def application() -> FastAPI:
    """Build the application without requiring a database connection."""
    return create_app(session_factory=sessionmaker())


def live_route_keys() -> set[tuple[str, str, str]]:
    """Return every method, path, and handler exposed by FastAPI."""
    return {
        (method, route.path, route.name)
        for route in application().routes
        for method in route.methods or set()
    }


def inventory_route_keys() -> set[tuple[str, str, str]]:
    """Return every inventoried method, path, and handler."""
    return {route_key(entry) for entry in RBAC_ROUTE_INVENTORY}


def route_key(entry: RbacRouteInventoryEntry) -> tuple[str, str, str]:
    """Return the stable comparison key for one inventory entry."""
    return entry.method, entry.path, entry.handler


def dependency_calls(route: APIRoute) -> set[Callable[..., Any] | None]:
    """Return direct and nested FastAPI dependency callables for one route."""
    dependencies = list(route.dependant.dependencies)
    calls: set[Callable[..., Any] | None] = set()
    while dependencies:
        dependency = dependencies.pop()
        calls.add(dependency.call)
        dependencies.extend(dependency.dependencies)
    return calls


def called_names(function: Callable[..., Any]) -> set[str]:
    """Return simple function names called by one route handler."""
    tree = ast.parse(dedent(inspect.getsource(function)))
    return {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
