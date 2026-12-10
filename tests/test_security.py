"""Sigurnosni testovi (marker: security).

Na ranjivoj verziji (v1-ranjivo) OČEKIVANO PADAJU, jer dokazuju da propusti
postoje. Nakon zakrpa (v2-zakrpljeno) moraju prolaziti. To je treći dokaz,
uz SAST i DAST izvještaje, da su ranjivosti uklonjene.

Pokretanje: pytest -m security
"""

import os

import pytest

pytestmark = pytest.mark.security


def test_sqli_payload_does_not_return_all_rows(client):
    r = client.get("/search", params={"q": "zzz' OR 1=1 --"})
    assert r.status_code == 200
    assert r.json() == []


def test_sqli_quote_does_not_crash(client):
    r = client.get("/search", params={"q": "O'Neil"})
    assert r.status_code == 200


def test_reflected_xss_is_escaped(client):
    payload = "<script>alert(1)</script>"
    r = client.get("/hello", params={"name": payload})
    assert payload not in r.text


def test_idor_other_users_order_is_hidden(client, alice_headers):
    # Narudžba 3 pripada korisniku bob.
    r = client.get("/orders/3", headers=alice_headers)
    assert r.status_code in (403, 404)


def test_errors_do_not_leak_stack_trace(client):
    r = client.get("/products/999")
    assert r.status_code == 404
    assert "trace" not in r.text
    assert "Traceback" not in r.text


def test_jwt_secret_comes_from_environment():
    from app import main

    assert main.JWT_SECRET == os.environ["JWT_SECRET"]


def test_security_headers_present(client):
    r = client.get("/")
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert "x-frame-options" in r.headers or "content-security-policy" in r.headers


def test_cookie_has_safe_flags(client):
    r = client.get("/")
    cookie = r.headers.get("set-cookie", "").lower()
    assert "httponly" in cookie
    assert "samesite" in cookie


def test_cors_is_not_wildcard_with_credentials(client):
    r = client.get("/health", headers={"Origin": "https://napadac.example"})
    assert r.headers.get("access-control-allow-origin") not in ("*", "https://napadac.example")
