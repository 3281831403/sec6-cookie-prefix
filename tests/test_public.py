"""Public smoke tests for cookie prefix handling."""

from __future__ import annotations

from ckprefix import (
    domain_match,
    is_host_only,
    normalize_domain,
    prefix_violations,
    split_cookie,
)


def test_attributes_are_lowercased() -> None:
    name, value, attrs = split_cookie("a=1; Path=/; Secure")
    assert (name, value, attrs) == ("a", "1", {"path": "/", "secure": None})


def test_first_duplicate_attribute_wins() -> None:
    assert split_cookie("a=1; Path=/; Path=/x")[2] == {"path": "/"}


def test_host_prefixed_cookie_rejects_any_domain() -> None:
    assert prefix_violations(
        "__Host-a=1; Secure; Path=/; Domain=example.com", "https://example.com"
    ) == ["domain-not-allowed"]


def test_host_prefixed_cookie_needs_root_path() -> None:
    assert prefix_violations("__Host-a=1; Secure; Path=/app", "https://example.com") == [
        "path-not-root"
    ]


def test_secure_prefixed_cookie_needs_https() -> None:
    assert prefix_violations("__Secure-a=1; Path=/", "http://example.com") == [
        "insecure-origin",
        "missing-secure",
    ]
    assert normalize_domain(".Example.COM") == "example.com"
    assert domain_match("a.example.com", "example.com") is True
    assert is_host_only("a=1; Secure") is True