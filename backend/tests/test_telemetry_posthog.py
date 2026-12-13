"""Tests for the PostHog transport of the anonymous telemetry ping.

Covers:
1. build_posthog_event - event name, distinct_id, properties incl. $lib,
   $lib_version and the ``"$ip": None`` opt-out of IP geolocation.
2. send_posthog_stats - posts to ``<host>/capture/``, honours the host
   override, skips with one INFO line when no key is configured and
   skips when a key is set without a host (there is no default host).
3. send_telemetry_ping / send_configured - NETMAPPER_TELEMETRY_URL wins
   over PostHog when set.
4. Network failures are swallowed and never raise.

The HTTP client is always mocked; no test makes a real request.
"""

from __future__ import annotations

import json
import logging

import pytest
from unittest.mock import MagicMock

from netmapper import telemetry as tel_mod
from netmapper.telemetry import (
    PAYLOAD_ALLOWED_FIELDS,
    POSTHOG_EVENT_NAME,
    build_posthog_event,
    collect_anonymous_payload,
    posthog_capture_url,
    send_configured,
    send_posthog_stats,
    send_telemetry_ping,
)

_KEY = "phc_testkeynotreal"
_HOST = "https://posthog.example.test"


@pytest.fixture
def clean_env(monkeypatch):
    """Neutralise any telemetry env leaking in from the developer's shell."""
    for name in (
        "NETMAPPER_TELEMETRY_ENABLED",
        "NETMAPPER_TELEMETRY_URL",
        "NETMAPPER_TELEMETRY_POSTHOG_KEY",
        "NETMAPPER_TELEMETRY_POSTHOG_HOST",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def mock_httpx(monkeypatch):
    """Swap the module-level httpx for a mock that reports HTTP 200."""
    resp = MagicMock()
    resp.is_success = True
    resp.status_code = 200

    client = MagicMock()
    client.post.return_value = resp

    monkeypatch.setattr(tel_mod, "_HTTPX_AVAILABLE", True)
    monkeypatch.setattr(tel_mod, "_httpx", client)
    return client


def _posted_body(client) -> dict:
    return json.loads(client.post.call_args.kwargs["content"].decode())


def _posted_url(client) -> str:
    return client.post.call_args.args[0]


# ---------------------------------------------------------------------------
# 1. Event shape
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestBuildPostHogEvent:
    def test_shape(self, test_db):
        payload = collect_anonymous_payload(test_db)
        event = build_posthog_event(payload, _KEY)

        assert event["api_key"] == _KEY
        assert event["event"] == POSTHOG_EVENT_NAME == "netmapper_ping"
        assert event["distinct_id"] == payload["install_id"]
        assert event["timestamp"]

    def test_properties_carry_every_other_payload_field(self, test_db):
        payload = collect_anonymous_payload(test_db)
        props = build_posthog_event(payload, _KEY)["properties"]

        for field in PAYLOAD_ALLOWED_FIELDS - {"install_id"}:
            assert props[field] == payload[field]
        assert "install_id" not in props

    def test_lib_and_ip_properties(self, test_db):
        payload = collect_anonymous_payload(test_db)
        props = build_posthog_event(payload, _KEY)["properties"]

        assert props["$lib"] == "netmapper"
        assert props["$lib_version"] == tel_mod._NETMAPPER_VERSION
        assert "$ip" in props
        assert props["$ip"] is None


# ---------------------------------------------------------------------------
# 2. send_posthog_stats
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestCaptureUrl:
    def test_no_default_host(self, clean_env):
        # No PostHog host ships with NETMapper: unset means no URL at all.
        assert posthog_capture_url() is None
        assert posthog_capture_url("   ") is None
        assert not hasattr(tel_mod, "POSTHOG_DEFAULT_HOST")

    def test_env_host_override(self, clean_env, monkeypatch):
        other = "https://eu.i.posthog.com"
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_HOST", other)
        assert posthog_capture_url() == f"{other}/capture/"

    def test_trailing_slash_is_not_doubled(self, clean_env):
        assert (
            posthog_capture_url("https://ph.example/") == "https://ph.example/capture/"
        )


@pytest.mark.unit
class TestSendPostHogStats:
    def test_posts_capture_event(self, test_db, clean_env, monkeypatch, mock_httpx):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", _KEY)
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_HOST", _HOST)

        assert send_posthog_stats(test_db) is True

        assert _posted_url(mock_httpx) == f"{_HOST}/capture/"
        body = _posted_body(mock_httpx)
        assert body["event"] == "netmapper_ping"
        assert body["api_key"] == _KEY
        assert body["properties"]["$lib"] == "netmapper"
        assert body["properties"]["$ip"] is None

    def test_host_override_is_used(self, test_db, clean_env, monkeypatch, mock_httpx):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", _KEY)
        monkeypatch.setenv(
            "NETMAPPER_TELEMETRY_POSTHOG_HOST", "https://eu.i.posthog.com"
        )

        assert send_posthog_stats(test_db) is True
        assert _posted_url(mock_httpx) == "https://eu.i.posthog.com/capture/"

    def test_empty_key_skips_with_info_log(
        self, test_db, clean_env, mock_httpx, caplog
    ):
        with caplog.at_level(logging.INFO, logger="netmapper.telemetry"):
            result = send_posthog_stats(test_db)

        assert result is False
        mock_httpx.post.assert_not_called()
        messages = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
        assert any("no PostHog key configured" in m for m in messages)

    def test_key_without_host_skips(self, test_db, clean_env, monkeypatch, mock_httpx):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", _KEY)

        assert send_posthog_stats(test_db) is False
        mock_httpx.post.assert_not_called()

    def test_non_2xx_returns_false(self, test_db, clean_env, monkeypatch, mock_httpx):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", _KEY)
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_HOST", _HOST)
        mock_httpx.post.return_value.is_success = False
        mock_httpx.post.return_value.status_code = 503

        assert send_posthog_stats(test_db) is False

    def test_network_error_is_swallowed(
        self, test_db, clean_env, monkeypatch, mock_httpx, caplog
    ):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", _KEY)
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_HOST", _HOST)
        mock_httpx.post.side_effect = RuntimeError("connection refused")

        with caplog.at_level(logging.WARNING, logger="netmapper.telemetry"):
            result = send_posthog_stats(test_db)

        assert result is False
        assert any(r.levelno == logging.WARNING for r in caplog.records)


# ---------------------------------------------------------------------------
# 3. Transport precedence
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestTransportPrecedence:
    def test_telemetry_url_wins_over_posthog(
        self, test_db, clean_env, monkeypatch, mock_httpx
    ):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_URL", "https://collector.test/v1/ping")
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", _KEY)

        assert send_telemetry_ping(test_db) is True

        assert _posted_url(mock_httpx) == "https://collector.test/v1/ping"
        body = _posted_body(mock_httpx)
        assert "api_key" not in body
        assert "install_id" in body  # raw payload, not a capture event

    def test_posthog_used_when_no_url(
        self, test_db, clean_env, monkeypatch, mock_httpx
    ):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", _KEY)
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_HOST", _HOST)

        assert send_configured(test_db) is True
        assert _posted_url(mock_httpx) == f"{_HOST}/capture/"

    def test_ping_skipped_when_disabled(self, test_db, monkeypatch, mock_httpx):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", "false")
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", _KEY)

        assert send_telemetry_ping(test_db) is False
        mock_httpx.post.assert_not_called()


# ---------------------------------------------------------------------------
# 4. Defaults: no key, no host, no request
# ---------------------------------------------------------------------------


@pytest.fixture
def no_urllib(monkeypatch):
    """Make the stdlib fallback fail loudly if anything tries to use it."""
    import urllib.request

    opener = MagicMock(side_effect=AssertionError("urlopen must not be called"))
    monkeypatch.setattr(urllib.request, "urlopen", opener)
    return opener


@pytest.mark.unit
class TestNothingSentByDefault:
    """The release ships with no PostHog key or host: no request goes anywhere."""

    def test_defaults_have_no_destination(self, clean_env):
        assert tel_mod.destination_configured() is False
        assert tel_mod.posthog_configured() is False

    def test_daily_ping_makes_no_request(
        self, test_db, clean_env, mock_httpx, no_urllib
    ):
        # The switch is on by default, so this exercises the real send path.
        assert tel_mod.resolve_enabled(test_db) == (True, "default")
        assert send_telemetry_ping(test_db) is False
        mock_httpx.post.assert_not_called()
        no_urllib.assert_not_called()

    def test_manual_send_makes_no_request(
        self, test_db, clean_env, mock_httpx, no_urllib
    ):
        assert send_configured(test_db) is False
        assert send_posthog_stats(test_db) is False
        mock_httpx.post.assert_not_called()
        no_urllib.assert_not_called()

    def test_stdlib_fallback_makes_no_request(
        self, test_db, clean_env, monkeypatch, no_urllib
    ):
        monkeypatch.setattr(tel_mod, "_HTTPX_AVAILABLE", False)
        monkeypatch.setattr(tel_mod, "_httpx", None)

        assert send_telemetry_ping(test_db) is False
        no_urllib.assert_not_called()

    @pytest.mark.parametrize(
        "env",
        [
            {"NETMAPPER_TELEMETRY_POSTHOG_KEY": _KEY},
            {"NETMAPPER_TELEMETRY_POSTHOG_HOST": _HOST},
            {
                "NETMAPPER_TELEMETRY_POSTHOG_KEY": " ",
                "NETMAPPER_TELEMETRY_POSTHOG_HOST": _HOST,
            },
        ],
    )
    def test_half_configured_posthog_makes_no_request(
        self, test_db, clean_env, monkeypatch, mock_httpx, no_urllib, env
    ):
        for name, value in env.items():
            monkeypatch.setenv(name, value)

        assert tel_mod.destination_configured() is False
        assert send_telemetry_ping(test_db) is False
        mock_httpx.post.assert_not_called()
        no_urllib.assert_not_called()

    def test_key_and_host_set_by_operator_sends(
        self, test_db, clean_env, monkeypatch, mock_httpx
    ):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", _KEY)
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_HOST", _HOST + "/")

        assert tel_mod.destination_configured() is True
        assert send_telemetry_ping(test_db) is True
        mock_httpx.post.assert_called_once()
        assert _posted_url(mock_httpx) == f"{_HOST}/capture/"
        assert _posted_body(mock_httpx)["api_key"] == _KEY
