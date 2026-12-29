"""Tests for the authorization/scope gate — this is the safety-critical piece."""
import pytest

from vaptkit.core.scope import ScopeConfig, ScopeError, ScopeGuard


def _cfg(**overrides):
    base = dict(authorized=True, allowed_hosts=["example.com", "*.example.org"],
                excluded_hosts=[], max_requests_per_second=5)
    base.update(overrides)
    return ScopeConfig(**base)


def test_refuses_without_authorized_flag():
    with pytest.raises(ScopeError):
        ScopeGuard(_cfg(authorized=False), cli_confirmed=True)


def test_refuses_without_cli_confirm():
    with pytest.raises(ScopeError):
        ScopeGuard(_cfg(authorized=True), cli_confirmed=False)


def test_refuses_with_empty_allowed_hosts():
    with pytest.raises(ScopeError):
        ScopeGuard(_cfg(allowed_hosts=[]), cli_confirmed=True)


def test_allows_exact_host():
    guard = ScopeGuard(_cfg(), cli_confirmed=True)
    guard.check("https://example.com/path")  # should not raise


def test_allows_wildcard_subdomain():
    guard = ScopeGuard(_cfg(), cli_confirmed=True)
    guard.check("https://sub.example.org/path")  # should not raise


def test_blocks_out_of_scope_host():
    guard = ScopeGuard(_cfg(), cli_confirmed=True)
    with pytest.raises(ScopeError):
        guard.check("https://not-authorized.com/")


def test_excluded_host_blocked_even_if_in_allowed_range():
    guard = ScopeGuard(_cfg(allowed_hosts=["*.example.com"], excluded_hosts=["prod.example.com"]), cli_confirmed=True)
    guard.check("https://staging.example.com/")  # allowed
    with pytest.raises(ScopeError):
        guard.check("https://prod.example.com/")  # explicitly excluded
