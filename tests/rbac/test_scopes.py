"""Tests for administrative RBAC path-scope helpers."""

from pathlib import PurePosixPath

import pytest

from sftp_access_manager.rbac.scopes import InvalidScopeError, normalize_path_scope, path_scope_contains


def test_normalize_path_scope_accepts_normalized_absolute_scope() -> None:
    assert normalize_path_scope("/managed/customer-a") == PurePosixPath("/managed/customer-a")


def test_path_scope_contains_exact_match() -> None:
    assert path_scope_contains("/managed/customer-a", "/managed/customer-a") is True


def test_path_scope_contains_child_scope() -> None:
    assert path_scope_contains("/managed/customer-a", "/managed/customer-a/inbound") is True


def test_path_scope_rejects_sibling_scope() -> None:
    assert path_scope_contains("/managed/customer-a", "/managed/customer-b/inbound") is False


def test_path_scope_rejects_prefix_trick() -> None:
    assert path_scope_contains("/managed/customer-a", "/managed/customer-ab") is False


def test_path_scope_rejects_traversal() -> None:
    with pytest.raises(InvalidScopeError, match="normalized"):
        path_scope_contains("/managed/customer-a", "/managed/customer-a/../customer-b")


def test_path_scope_rejects_relative_paths() -> None:
    with pytest.raises(InvalidScopeError, match="absolute"):
        normalize_path_scope("managed/customer-a")


def test_path_scope_rejects_root_escape_traversal() -> None:
    with pytest.raises(InvalidScopeError, match="escape filesystem root"):
        normalize_path_scope("/..")

