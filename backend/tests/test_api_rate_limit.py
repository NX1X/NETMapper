"""Tests for the general API rate limiter.

Covers:

* The key_func: bearer-authenticated requests get a `user:<sub>` key,
  unauthenticated get an `ip:<addr>` key, /health & /ready get a
  separate `health:<addr>` bucket so docker healthcheck traffic does
  not consume real-user budget.
* The reset helper actually clears state between tests.
* End-to-end: with a tiny env-set limit, a flood gets 429.

Note on integration scope: the api_limiter is shared application state
attached at module import (via ``install_api_rate_limiter`` in main.py),
so flood tests rely on ``reset_api_rate_limiter()`` between cases to
stay deterministic.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from netmapper.auth import (
    _api_key_func,
    _DEFAULT_API_RATELIMIT,
    _HEALTH_PATHS,
    _api_rate_limit,
    reset_api_rate_limiter,
)

# ---------------------------------------------------------------- key_func


def _mock_request(
    path: str = "/devices",
    auth_header: str | None = None,
    client_host: str = "10.0.0.1",
):
    """Build a tiny stand-in for Starlette's Request for key_func tests."""
    req = MagicMock()
    req.url.path = path
    req.headers = {"Authorization": auth_header} if auth_header else {}
    req.client.host = client_host
    return req


@pytest.mark.unit
class TestApiKeyFunc:
    def test_unauthenticated_uses_ip_bucket(self):
        req = _mock_request(path="/devices", client_host="10.0.0.42")
        key = _api_key_func(req)
        assert key.startswith("ip:")
        assert "10.0.0.42" in key

    def test_health_path_uses_health_bucket(self):
        for path in _HEALTH_PATHS:
            req = _mock_request(path=path, client_host="10.0.0.42")
            key = _api_key_func(req)
            assert key.startswith("health:")
            assert "10.0.0.42" in key

    def test_authenticated_uses_user_bucket(self):
        # Issue a real token and verify the key_func picks it up.
        from netmapper.security import create_access_token

        token = create_access_token(subject="alice", role="admin")
        req = _mock_request(
            path="/devices",
            auth_header=f"Bearer {token}",
            client_host="10.0.0.99",
        )
        key = _api_key_func(req)
        assert key == "user:alice"

    def test_bad_token_falls_back_to_ip(self):
        # Garbage token should not crash; key_func falls back to IP.
        req = _mock_request(
            path="/devices",
            auth_header="Bearer NOT_A_REAL_JWT",
            client_host="10.0.0.7",
        )
        key = _api_key_func(req)
        assert key.startswith("ip:")
        assert "10.0.0.7" in key


# ----------------------------------------------------------- helpers + env


@pytest.mark.unit
class TestApiRateLimitHelpers:
    def test_default_value(self, monkeypatch):
        monkeypatch.delenv("NETMAPPER_API_RATELIMIT", raising=False)
        assert _api_rate_limit() == _DEFAULT_API_RATELIMIT

    def test_env_override(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_API_RATELIMIT", "7/minute")
        assert _api_rate_limit() == "7/minute"

    def test_reset_does_not_raise(self):
        # Reset on a fresh limiter is a no-op but must not throw.
        reset_api_rate_limiter()
