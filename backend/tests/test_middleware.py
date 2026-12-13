"""Tests for backend/middleware.py - CORS (T15) + security headers (T16).

These exercise the install_cors / install_security_headers helpers in
isolation against a fresh FastAPI() app, rather than going through the
shared `client` fixture from conftest.py. That keeps the CORS env-var
manipulation hermetic - the shared `client` is bound to the real
``main:app`` which has CORS installed at import time, so monkeypatching
``NETMAPPER_CORS_ORIGINS`` after the fact would not change behaviour.
"""

from __future__ import annotations


import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from netmapper.middleware import (
    ENV_CORS_ORIGINS,
    _parse_origins,
    install_cors,
    install_security_headers,
)


def _build_app(
    *,
    install_cors_middleware: bool = False,
    install_headers: bool = False,
) -> FastAPI:
    """Build a tiny FastAPI app with a single GET / handler for testing."""
    app = FastAPI()
    if install_cors_middleware:
        install_cors(app)
    if install_headers:
        install_security_headers(app)

    @app.get("/")
    def root():
        return {"ok": True}

    return app


# ---------------------------------------------------------------- parse_origins


@pytest.mark.unit
class TestParseOrigins:
    """Tests for the CSV-origin parser."""

    def test_none_returns_empty(self):
        assert _parse_origins(None) == []

    def test_empty_string_returns_empty(self):
        assert _parse_origins("") == []
        assert _parse_origins("   ") == []

    def test_single_origin(self):
        assert _parse_origins("http://localhost:5173") == ["http://localhost:5173"]

    def test_multiple_origins_with_whitespace(self):
        out = _parse_origins("http://a.example , http://b.example,http://c.example")
        assert out == ["http://a.example", "http://b.example", "http://c.example"]

    def test_dedup_preserves_first_seen_order(self):
        out = _parse_origins("http://a , http://b , http://a")
        assert out == ["http://a", "http://b"]

    def test_strips_only_empty_pieces(self):
        # Leading + trailing commas, all-whitespace pieces -> still parses
        # the real entries in order.
        out = _parse_origins(",http://a , , http://b ,")
        assert out == ["http://a", "http://b"]


# ---------------------------------------------------------------- CORS (T15)


@pytest.mark.unit
class TestInstallCorsDev:
    """In development (NETMAPPER_ENV unset/dev) CORS defaults to localhost:5173."""

    def test_dev_default_allows_localhost_5173(self, monkeypatch):
        monkeypatch.delenv(ENV_CORS_ORIGINS, raising=False)
        monkeypatch.delenv("NETMAPPER_ENV", raising=False)

        app = _build_app(install_cors_middleware=True)
        with TestClient(app) as client:
            r = client.get("/", headers={"Origin": "http://localhost:5173"})
        assert r.status_code == 200
        assert r.headers.get("access-control-allow-origin") == "http://localhost:5173"

    def test_dev_default_blocks_other_origins(self, monkeypatch):
        monkeypatch.delenv(ENV_CORS_ORIGINS, raising=False)
        monkeypatch.delenv("NETMAPPER_ENV", raising=False)

        app = _build_app(install_cors_middleware=True)
        with TestClient(app) as client:
            r = client.get("/", headers={"Origin": "http://evil.example"})
        # Response still 200 (CORS is a browser-side check), but the
        # ACAO header should NOT be set for an origin we don't allow.
        assert r.status_code == 200
        assert "access-control-allow-origin" not in {
            k.lower() for k in r.headers.keys()
        }


@pytest.mark.unit
class TestInstallCorsExplicitOrigins:
    """An explicit NETMAPPER_CORS_ORIGINS value overrides defaults."""

    def test_explicit_origins_are_allowed(self, monkeypatch):
        monkeypatch.setenv(
            ENV_CORS_ORIGINS,
            "https://netmapper.example.com, https://admin.example.com",
        )
        monkeypatch.delenv("NETMAPPER_ENV", raising=False)

        app = _build_app(install_cors_middleware=True)
        with TestClient(app) as client:
            r = client.get("/", headers={"Origin": "https://admin.example.com"})
        assert r.status_code == 200
        assert (
            r.headers.get("access-control-allow-origin") == "https://admin.example.com"
        )

    def test_explicit_origins_block_unlisted(self, monkeypatch):
        monkeypatch.setenv(ENV_CORS_ORIGINS, "https://netmapper.example.com")
        monkeypatch.delenv("NETMAPPER_ENV", raising=False)

        app = _build_app(install_cors_middleware=True)
        with TestClient(app) as client:
            r = client.get("/", headers={"Origin": "http://localhost:5173"})
        assert "access-control-allow-origin" not in {
            k.lower() for k in r.headers.keys()
        }

    def test_preflight_returns_allow_headers_and_methods(self, monkeypatch):
        monkeypatch.setenv(ENV_CORS_ORIGINS, "http://localhost:5173")
        monkeypatch.delenv("NETMAPPER_ENV", raising=False)

        app = _build_app(install_cors_middleware=True)
        with TestClient(app) as client:
            r = client.options(
                "/",
                headers={
                    "Origin": "http://localhost:5173",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "authorization,content-type",
                },
            )
        assert r.status_code in (200, 204)
        # CORSMiddleware lowercases the requested headers when echoing them.
        allow_headers = r.headers.get("access-control-allow-headers", "").lower()
        assert "authorization" in allow_headers
        assert "content-type" in allow_headers
        allow_methods = r.headers.get("access-control-allow-methods", "")
        assert "POST" in allow_methods


@pytest.mark.unit
class TestInstallCorsProductionFailClosed:
    """Production with no NETMAPPER_CORS_ORIGINS denies all cross-origin."""

    def test_production_unset_denies_localhost(self, monkeypatch):
        monkeypatch.delenv(ENV_CORS_ORIGINS, raising=False)
        monkeypatch.setenv("NETMAPPER_ENV", "production")

        app = _build_app(install_cors_middleware=True)
        with TestClient(app) as client:
            r = client.get("/", headers={"Origin": "http://localhost:5173"})
        # The same-origin request still succeeds, but no ACAO header for
        # the cross-origin caller - that's the fail-closed posture.
        assert r.status_code == 200
        assert "access-control-allow-origin" not in {
            k.lower() for k in r.headers.keys()
        }


# -------------------------------------------------- Security headers (T16)


@pytest.mark.unit
class TestSecurityHeaders:
    """install_security_headers must set the documented header set."""

    def test_static_headers_present_on_200(self):
        app = _build_app(install_headers=True)
        with TestClient(app) as client:
            r = client.get("/")
        assert r.status_code == 200
        assert r.headers.get("X-Content-Type-Options") == "nosniff"
        assert r.headers.get("X-Frame-Options") == "DENY"
        assert r.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
        assert r.headers.get("Content-Security-Policy") == (
            "default-src 'none'; frame-ancestors 'none'"
        )
        assert r.headers.get("Permissions-Policy") == (
            "camera=(), microphone=(), geolocation=()"
        )

    def test_hsts_not_set_on_http_request(self):
        app = _build_app(install_headers=True)
        # TestClient defaults to http://testserver, scheme="http".
        with TestClient(app) as client:
            r = client.get("/")
        assert "strict-transport-security" not in {k.lower() for k in r.headers.keys()}

    def test_hsts_set_on_https_request(self):
        app = _build_app(install_headers=True)
        # TestClient supports an https base_url; this exercises the
        # scheme=='https' branch of the middleware.
        with TestClient(app, base_url="https://testserver") as client:
            r = client.get("/")
        assert (
            r.headers.get("Strict-Transport-Security")
            == "max-age=63072000; includeSubDomains"
        )

    def test_existing_response_header_is_not_overridden(self):
        """If an endpoint set a header explicitly, the middleware respects it."""
        app = FastAPI()
        install_security_headers(app)

        @app.get("/custom")
        def custom():
            from fastapi.responses import JSONResponse

            return JSONResponse(
                {"ok": True},
                headers={"X-Frame-Options": "SAMEORIGIN"},
            )

        with TestClient(app) as client:
            r = client.get("/custom")
        assert r.headers.get("X-Frame-Options") == "SAMEORIGIN"
        # Other defaults still applied.
        assert r.headers.get("X-Content-Type-Options") == "nosniff"

    def test_headers_present_on_error_response(self):
        """A 404 must still carry the security headers."""
        app = _build_app(install_headers=True)
        with TestClient(app) as client:
            r = client.get("/no-such-route")
        assert r.status_code == 404
        assert r.headers.get("X-Content-Type-Options") == "nosniff"
        assert r.headers.get("X-Frame-Options") == "DENY"
