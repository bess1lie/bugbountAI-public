from __future__ import annotations

from framework.core.scope import Scope


def test_empty_scope():
    s = Scope()
    assert s.is_in_scope("example.com") is False
    assert s.can_scan("example.com") is False


def test_wildcard_allow():
    s = Scope(allowlist=["*.example.com"])
    assert s.is_in_scope("sub.example.com") is True
    # Wildcard *.example.com does NOT include bare root for storage
    assert s.is_in_scope("example.com") is False
    # But CAN scan bare root to discover subdomains
    assert s.can_scan("example.com") is True
    # Not in scope at all
    assert s.can_scan("evil.com") is False


def test_bare_domain_allow():
    s = Scope(allowlist=["api.example.com"])
    assert s.is_in_scope("api.example.com") is True
    assert s.is_in_scope("sub.api.example.com") is True
    assert s.can_scan("api.example.com") is True


def test_deny_overrides():
    s = Scope(allowlist=["*.example.com"], denylist=["admin.example.com"])
    assert s.is_in_scope("sub.example.com") is True
    assert s.is_in_scope("admin.example.com") is False
    assert s.can_scan("admin.example.com") is False


def test_targets_property():
    s = Scope(allowlist=["*.example.com", "api.test.com"])
    targets = s.targets
    assert "example.com" in targets
    assert "api.test.com" in targets


def test_multiple_wildcards():
    s = Scope(allowlist=["*.foo.com", "*.bar.org"])
    assert s.is_in_scope("x.foo.com") is True
    assert s.is_in_scope("x.bar.org") is True
    assert s.is_in_scope("foo.com") is False
    assert s.can_scan("foo.com") is True
    assert s.can_scan("bar.org") is True
