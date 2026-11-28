"""Public smoke tests for SameSite cookie decisions."""

from __future__ import annotations

from samesitel import should_send, site_of

BASE = {
    "name": "sid",
    "value": "1",
    "domain": "example.com",
    "path": "/",
    "secure": True,
    "samesite": "lax",
}

CROSS = {
    "url": "https://app.example.com/callback",
    "method": "GET",
    "top_level": True,
    "site": "evil.test",
}


def test_registrable_domain_uses_suffix_table() -> None:
    assert site_of("https://shop.example.co.uk/cart") == "example.co.uk"


def test_lax_blocks_cross_site_post() -> None:
    assert should_send(BASE, dict(CROSS, method="POST")) is False


def test_none_without_secure_is_blocked() -> None:
    cookie = dict(BASE, samesite="none", secure=False)
    assert should_send(cookie, CROSS) is False


def test_path_must_match() -> None:
    cookie = dict(BASE, path="/admin")
    request = {"url": "https://app.example.com/public", "method": "GET"}
    assert should_send(cookie, request) is False


def test_domain_match_requires_label_boundary() -> None:
    cookie = dict(BASE, samesite="none")
    request = {"url": "https://notexample.com/x", "method": "GET", "top_level": True}
    assert should_send(cookie, request) is False