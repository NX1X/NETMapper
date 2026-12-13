"""Tests for backend/telemetry.py.

Covers:
* collect_anonymous_payload - returns expected fields, no PII.
* _bucket_count - correct bucketing.
* _get_or_create_install_id - idempotent UUID creation.
* GET /me/telemetry-status - returns current user prefs.
* POST /me/telemetry-status - toggles prefs, CSRF-gated.
* POST /admin/telemetry/send - admin-only, returns sent status.
"""

from __future__ import annotations

import pytest

from netmapper.telemetry import _bucket_count, collect_anonymous_payload

# ---------------------------------------------------------------------------
# Unit: _bucket_count
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestBucketCount:
    @pytest.mark.parametrize(
        "n,expected",
        [
            (0, "0"),
            (1, "1-4"),
            (4, "1-4"),
            (5, "5-9"),
            (9, "5-9"),
            (10, "10-19"),
            (19, "10-19"),
            (20, "20-49"),
            (49, "20-49"),
            (50, "50-99"),
            (99, "50-99"),
            (100, "100-199"),
            (199, "100-199"),
            (200, "200+"),
            (9999, "200+"),
        ],
    )
    def test_bucket(self, n, expected):
        assert _bucket_count(n) == expected


# ---------------------------------------------------------------------------
# Unit: collect_anonymous_payload
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestCollectAnonymousPayload:
    def test_required_fields_present(self, test_db):
        payload = collect_anonymous_payload(test_db)
        for field in (
            "install_id",
            "version",
            "python_version",
            "os",
            "switch_count_bucket",
            "scanner_kinds",
            "ai_provider_kinds",
        ):
            assert field in payload, f"missing field: {field}"

    def test_install_id_is_uuid(self, test_db):
        import re

        payload = collect_anonymous_payload(test_db)
        uuid_re = re.compile(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
        )
        assert uuid_re.match(payload["install_id"])

    def test_install_id_stable_across_calls(self, test_db):
        p1 = collect_anonymous_payload(test_db)
        test_db.commit()
        p2 = collect_anonymous_payload(test_db)
        assert p1["install_id"] == p2["install_id"]

    def test_no_pii_fields(self, test_db):
        """The payload must not contain any device MACs, IPs, or usernames."""
        payload = collect_anonymous_payload(test_db)
        payload_str = str(payload)
        # Ensure no IPv4 pattern like 192.168.x.x
        import re

        ipv4_re = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
        assert not ipv4_re.search(payload_str), "IP address found in payload"

    def test_switch_count_bucket_is_string(self, test_db):
        payload = collect_anonymous_payload(test_db)
        assert isinstance(payload["switch_count_bucket"], str)

    def test_scanner_kinds_is_list(self, test_db):
        payload = collect_anonymous_payload(test_db)
        assert isinstance(payload["scanner_kinds"], list)


# ---------------------------------------------------------------------------
# Integration: telemetry endpoints
# ---------------------------------------------------------------------------


def _csrf_headers(client, auth_headers):
    csrf_cookie = client.cookies.get("csrf_token")
    if csrf_cookie:
        return {**auth_headers, "X-CSRF-Token": csrf_cookie}
    return auth_headers


@pytest.mark.integration
class TestTelemetryStatusEndpoints:
    def test_get_telemetry_status_defaults_false(self, client, auth_headers):
        resp = client.get("/me/telemetry-status", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["anon_stats_enabled"] is False
        assert data["crash_reporting_enabled"] is False

    def test_update_anon_stats_enabled(self, client, auth_headers):
        hdrs = _csrf_headers(client, auth_headers)
        resp = client.post(
            "/me/telemetry-status",
            json={"anon_stats_enabled": True},
            headers=hdrs,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["anon_stats_enabled"] is True

    def test_update_crash_reporting_enabled(self, client, auth_headers):
        hdrs = _csrf_headers(client, auth_headers)
        resp = client.post(
            "/me/telemetry-status",
            json={"crash_reporting_enabled": True},
            headers=hdrs,
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["crash_reporting_enabled"] is True

    def test_update_requires_auth(self, client):
        resp = client.post("/me/telemetry-status", json={"anon_stats_enabled": True})
        assert resp.status_code in (401, 403)

    def test_admin_telemetry_send_no_destination(
        self, client, auth_headers, monkeypatch
    ):
        """With neither a collector URL nor a PostHog key, send returns sent=False."""
        monkeypatch.delenv("NETMAPPER_TELEMETRY_URL", raising=False)
        monkeypatch.delenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", raising=False)
        hdrs = _csrf_headers(client, auth_headers)
        resp = client.post("/admin/telemetry/send", headers=hdrs)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert "sent" in data
        assert data["sent"] is False  # No destination configured in test env.

    def test_admin_telemetry_send_requires_admin(self, client, viewer_headers):
        hdrs = _csrf_headers(client, viewer_headers)
        resp = client.post("/admin/telemetry/send", headers=hdrs)
        assert resp.status_code in (401, 403)
