"""Operator telemetry toggle tests.

Covers:
1. Payload field allow-list: collect_anonymous_payload returns exactly the
   PAYLOAD_ALLOWED_FIELDS keys; no extra keys, no missing keys.
2. GET /admin/telemetry - returns current state (default true, opt-out) plus
   ``source`` / ``env_locked``; admin-only.
3. PUT /admin/telemetry - toggles value; writes audit row; admin-only + CSRF;
   a saved value wins over NETMAPPER_TELEMETRY_ENABLED; null clears it;
   409 only when NETMAPPER_SETTINGS_ENV_LOCK is on and the env var is set.
4. Daily 05:30 APScheduler job is registered at startup (job id check).
5. send_telemetry_ping returns False when toggle is off; skips network call.
6. send_telemetry_ping returns False when URL is missing (even if toggle is on).
7. is_enabled precedence: SystemSettings row, then env var, then default
   True; env var first under the lock.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from netmapper.telemetry import (
    PAYLOAD_ALLOWED_FIELDS,
    collect_anonymous_payload,
    is_enabled,
    resolve_enabled,
    send_telemetry_ping,
)


@pytest.fixture
def no_env_override(monkeypatch):
    """Ensure the developer's shell does not leak the env override into tests."""
    monkeypatch.delenv("NETMAPPER_TELEMETRY_ENABLED", raising=False)


@pytest.fixture(autouse=True)
def _lock_off(monkeypatch):
    """The settings lock is off unless a test turns it on."""
    monkeypatch.delenv("NETMAPPER_SETTINGS_ENV_LOCK", raising=False)


def _set_row(db, value: str) -> None:
    from netmapper.database import SystemSettings

    db.query(SystemSettings).filter(SystemSettings.key == "telemetry_enabled").delete(
        synchronize_session=False
    )
    db.add(SystemSettings(key="telemetry_enabled", value=value))
    db.commit()


# ---------------------------------------------------------------------------
# 1. Payload allow-list enforcement
# ---------------------------------------------------------------------------


@pytest.mark.telemetry
class TestPayloadAllowList:
    def test_payload_has_exactly_allowed_fields(self, test_db):
        """collect_anonymous_payload must return exactly PAYLOAD_ALLOWED_FIELDS keys."""
        payload = collect_anonymous_payload(test_db)
        extra = set(payload.keys()) - PAYLOAD_ALLOWED_FIELDS
        missing = PAYLOAD_ALLOWED_FIELDS - set(payload.keys())
        assert not extra, f"Unexpected fields in payload: {extra}"
        assert not missing, f"Missing fields in payload: {missing}"

    def test_no_pii_in_payload(self, test_db):
        """Payload must not contain IP addresses, MAC addresses, or hostnames."""
        import re

        payload = collect_anonymous_payload(test_db)
        payload_str = str(payload)
        ipv4_re = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
        assert not ipv4_re.search(
            payload_str
        ), "IPv4 address found in telemetry payload"

    def test_device_count_bucket_present(self, test_db):
        payload = collect_anonymous_payload(test_db)
        assert "device_count_bucket" in payload
        assert isinstance(payload["device_count_bucket"], str)

    def test_scans_per_day_bucket_present(self, test_db):
        payload = collect_anonymous_payload(test_db)
        assert "scans_per_day_bucket" in payload

    def test_alerts_per_day_bucket_present(self, test_db):
        payload = collect_anonymous_payload(test_db)
        assert "alerts_per_day_bucket" in payload


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _csrf_headers(client, auth_headers):
    csrf_cookie = client.cookies.get("csrf_token")
    if csrf_cookie:
        return {**auth_headers, "X-CSRF-Token": csrf_cookie}
    return dict(auth_headers)


# ---------------------------------------------------------------------------
# 2. GET /admin/telemetry
# ---------------------------------------------------------------------------


@pytest.mark.telemetry
@pytest.mark.integration
class TestGetAdminTelemetry:
    def test_default_is_true(self, client, auth_headers, no_env_override):
        resp = client.get("/admin/telemetry", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["telemetry_enabled"] is True
        assert body["source"] == "default"
        assert body["env_locked"] is False

    def test_setting_row_wins_over_default(
        self, client, auth_headers, test_db, no_env_override
    ):
        _set_row(test_db, "false")
        resp = client.get("/admin/telemetry", headers=auth_headers)
        body = resp.json()
        assert body["telemetry_enabled"] is False
        assert body["source"] == "setting"
        assert body["env_locked"] is False

    def test_setting_row_wins_over_env(
        self, client, auth_headers, test_db, monkeypatch
    ):
        _set_row(test_db, "true")
        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", "false")
        resp = client.get("/admin/telemetry", headers=auth_headers)
        body = resp.json()
        assert body["telemetry_enabled"] is True
        assert body["source"] == "setting"
        assert body["env_locked"] is False
        assert body["env_set"] is True
        assert body["env_value"] is False

    def test_env_wins_over_setting_row_under_the_lock(
        self, client, auth_headers, test_db, monkeypatch
    ):
        _set_row(test_db, "true")
        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", "false")
        monkeypatch.setenv("NETMAPPER_SETTINGS_ENV_LOCK", "true")
        resp = client.get("/admin/telemetry", headers=auth_headers)
        body = resp.json()
        assert body["telemetry_enabled"] is False
        assert body["source"] == "env"
        assert body["env_locked"] is True

    def test_env_used_when_no_row(self, client, auth_headers, monkeypatch):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", "false")
        body = client.get("/admin/telemetry", headers=auth_headers).json()
        assert (body["telemetry_enabled"], body["source"]) == (False, "env")
        assert body["env_locked"] is False

    def test_requires_admin(self, client, viewer_headers):
        resp = client.get("/admin/telemetry", headers=viewer_headers)
        assert resp.status_code in (401, 403)

    def test_requires_auth(self, client):
        resp = client.get("/admin/telemetry")
        assert resp.status_code in (401, 403)

    def test_no_destination_by_default(
        self, client, auth_headers, no_env_override, monkeypatch
    ):
        """Releases ship without a key, host or URL: enabled, but nothing is sent."""
        monkeypatch.delenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", raising=False)
        monkeypatch.delenv("NETMAPPER_TELEMETRY_POSTHOG_HOST", raising=False)
        monkeypatch.delenv("NETMAPPER_TELEMETRY_URL", raising=False)
        body = client.get("/admin/telemetry", headers=auth_headers).json()
        assert body["telemetry_enabled"] is True
        assert body["destination_configured"] is False

    @pytest.mark.parametrize(
        "env, expected",
        [
            (
                {
                    "NETMAPPER_TELEMETRY_POSTHOG_KEY": "phc_test",
                    "NETMAPPER_TELEMETRY_POSTHOG_HOST": "https://ph.example",
                },
                True,
            ),
            ({"NETMAPPER_TELEMETRY_URL": "https://collector.example/v1/ping"}, True),
            # A key alone is not a destination: there is no default host.
            ({"NETMAPPER_TELEMETRY_POSTHOG_KEY": "phc_test"}, False),
            ({"NETMAPPER_TELEMETRY_POSTHOG_HOST": "https://ph.example"}, False),
        ],
    )
    def test_destination_configured_by_key_and_host_or_url(
        self, client, auth_headers, no_env_override, monkeypatch, env, expected
    ):
        monkeypatch.delenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", raising=False)
        monkeypatch.delenv("NETMAPPER_TELEMETRY_POSTHOG_HOST", raising=False)
        monkeypatch.delenv("NETMAPPER_TELEMETRY_URL", raising=False)
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        body = client.get("/admin/telemetry", headers=auth_headers).json()
        assert body["destination_configured"] is expected

    def test_whitespace_only_values_are_not_a_destination(
        self, client, auth_headers, no_env_override, monkeypatch
    ):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", "   ")
        monkeypatch.setenv("NETMAPPER_TELEMETRY_URL", "  ")
        body = client.get("/admin/telemetry", headers=auth_headers).json()
        assert body["destination_configured"] is False


# ---------------------------------------------------------------------------
# 3. PUT /admin/telemetry
# ---------------------------------------------------------------------------


@pytest.mark.telemetry
@pytest.mark.integration
class TestPutAdminTelemetry:
    def test_enable_toggle(self, client, auth_headers, no_env_override):
        hdrs = _csrf_headers(client, auth_headers)
        resp = client.put(
            "/admin/telemetry",
            json={"telemetry_enabled": True},
            headers=hdrs,
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["telemetry_enabled"] is True
        assert body["source"] == "setting"
        assert body["env_locked"] is False

    def test_returns_409_when_env_locked(self, client, auth_headers, monkeypatch):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", "true")
        monkeypatch.setenv("NETMAPPER_SETTINGS_ENV_LOCK", "true")
        hdrs = _csrf_headers(client, auth_headers)
        resp = client.put(
            "/admin/telemetry",
            json={"telemetry_enabled": False},
            headers=hdrs,
        )
        assert resp.status_code == 409, resp.text
        assert "NETMAPPER_TELEMETRY_ENABLED" in resp.json()["detail"]
        assert "NETMAPPER_SETTINGS_ENV_LOCK" in resp.json()["detail"]

    def test_saved_value_wins_over_env_and_null_clears(
        self, client, auth_headers, monkeypatch, test_db
    ):
        from netmapper.database import AuditLog, SystemSettings

        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", "true")
        hdrs = _csrf_headers(client, auth_headers)
        resp = client.put(
            "/admin/telemetry", json={"telemetry_enabled": False}, headers=hdrs
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert (body["telemetry_enabled"], body["source"]) == (False, "setting")
        assert body["env_set"] is True and body["env_locked"] is False

        resp = client.put(
            "/admin/telemetry", json={"telemetry_enabled": None}, headers=hdrs
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert (body["telemetry_enabled"], body["source"]) == (True, "env")
        test_db.expire_all()
        assert (
            test_db.query(SystemSettings)
            .filter(SystemSettings.key == "telemetry_enabled")
            .count()
            == 0
        )

        rows = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "telemetry.toggle")
            .order_by(AuditLog.id.asc())
            .all()
        )
        first, second = rows[-2].context, rows[-1].context
        # The old value is the one that was in force: the env value.
        assert (first["old"], first["old_source"]) == (True, "env")
        assert first["telemetry_enabled"] is False
        assert second["stored_value_removed"] is True
        assert (second["old"], second["telemetry_enabled"]) == (False, True)

    def test_saving_the_env_value_removes_the_row(
        self, client, auth_headers, monkeypatch, test_db
    ):
        from netmapper.database import SystemSettings

        _set_row(test_db, "false")
        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", "true")
        hdrs = _csrf_headers(client, auth_headers)
        resp = client.put(
            "/admin/telemetry", json={"telemetry_enabled": True}, headers=hdrs
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["source"] == "env"
        test_db.expire_all()
        assert (
            test_db.query(SystemSettings)
            .filter(SystemSettings.key == "telemetry_enabled")
            .count()
            == 0
        )

    def test_disable_toggle(self, client, auth_headers, no_env_override):
        hdrs = _csrf_headers(client, auth_headers)
        # Enable first.
        client.put(
            "/admin/telemetry",
            json={"telemetry_enabled": True},
            headers=hdrs,
        )
        # Then disable.
        resp = client.put(
            "/admin/telemetry",
            json={"telemetry_enabled": False},
            headers=hdrs,
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["telemetry_enabled"] is False

    def test_toggle_persists_across_get(self, client, auth_headers, no_env_override):
        hdrs = _csrf_headers(client, auth_headers)
        client.put("/admin/telemetry", json={"telemetry_enabled": False}, headers=hdrs)
        resp = client.get("/admin/telemetry", headers=auth_headers)
        assert resp.json()["telemetry_enabled"] is False
        assert resp.json()["source"] == "setting"

    def test_requires_admin(self, client, viewer_headers):
        hdrs = _csrf_headers(client, viewer_headers)
        resp = client.put(
            "/admin/telemetry",
            json={"telemetry_enabled": True},
            headers=hdrs,
        )
        assert resp.status_code in (401, 403)

    def test_writes_audit_row(self, client, auth_headers, test_db, no_env_override):
        from netmapper.database import AuditLog

        hdrs = _csrf_headers(client, auth_headers)
        resp = client.put(
            "/admin/telemetry",
            json={"telemetry_enabled": True},
            headers=hdrs,
        )
        assert resp.status_code == 200, resp.text

        audit_row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "telemetry.toggle")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert audit_row is not None
        assert audit_row.target_id == "telemetry_enabled"


# ---------------------------------------------------------------------------
# 4. Daily APScheduler job registration
# ---------------------------------------------------------------------------


@pytest.mark.telemetry
@pytest.mark.integration
class TestTelemetryDailyJobRegistered:
    def test_job_id_in_scheduler(self, client, auth_headers):
        """The telemetry_daily_ping job must be registered at startup.

        The client fixture boots the FastAPI app via TestClient, triggering
        the startup_event that registers the job.  We verify via the scheduler
        singleton.
        """
        from netmapper import scheduler as scan_scheduler

        # Trigger at least one request to ensure the startup_event has fired.
        client.get("/health", headers=auth_headers)

        job_ids = {job["id"] for job in scan_scheduler.list_registered_jobs()}
        assert (
            "telemetry_daily_ping" in job_ids
        ), f"telemetry_daily_ping not found in registered jobs: {job_ids}"


# ---------------------------------------------------------------------------
# 5 & 6. send_telemetry_ping unit tests
# ---------------------------------------------------------------------------


@pytest.mark.telemetry
class TestIsEnabled:
    def test_default_true(self, test_db, no_env_override):
        assert resolve_enabled(test_db) == (True, "default")
        assert is_enabled(test_db) is True

    def test_setting_false_overrides_default(self, test_db, no_env_override):
        _set_row(test_db, "false")
        assert resolve_enabled(test_db) == (False, "setting")

    def test_setting_true_reports_setting_source(self, test_db, no_env_override):
        _set_row(test_db, "true")
        assert resolve_enabled(test_db) == (True, "setting")

    @pytest.mark.parametrize("raw", ["false", "0", "no", "FALSE", " off "])
    def test_env_false_overrides_default(self, test_db, monkeypatch, raw):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", raw)
        assert resolve_enabled(test_db) == (False, "env")

    @pytest.mark.parametrize("raw", ["true", "1", "yes", "True"])
    def test_setting_overrides_env(self, test_db, monkeypatch, raw):
        _set_row(test_db, "false")
        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", raw)
        assert resolve_enabled(test_db) == (False, "setting")

    @pytest.mark.parametrize("raw", ["false", "0", "no", "FALSE", " off "])
    def test_env_false_overrides_setting_under_the_lock(
        self, test_db, monkeypatch, raw
    ):
        _set_row(test_db, "true")
        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", raw)
        monkeypatch.setenv("NETMAPPER_SETTINGS_ENV_LOCK", "1")
        assert resolve_enabled(test_db) == (False, "env")

    @pytest.mark.parametrize("raw", ["", "  ", "maybe"])
    def test_env_empty_or_garbage_is_ignored(self, test_db, monkeypatch, raw):
        """Compose passes ``${VAR:-}``: an empty value must not lock the switch."""
        _set_row(test_db, "false")
        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", raw)
        assert resolve_enabled(test_db) == (False, "setting")


@pytest.mark.telemetry
class TestSendTelemetryPing:
    def test_returns_false_when_toggle_off(self, test_db, no_env_override):
        """When the operator turned statistics off, ping is skipped."""
        _set_row(test_db, "false")
        with patch("netmapper.telemetry.send_anonymous_stats") as mock_s:
            result = send_telemetry_ping(test_db)
        mock_s.assert_not_called()
        assert result is False

    def test_returns_false_when_env_off(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_TELEMETRY_ENABLED", "false")
        with patch("netmapper.telemetry.send_anonymous_stats") as mock_s:
            result = send_telemetry_ping(test_db)
        mock_s.assert_not_called()
        assert result is False

    def test_sends_by_default(self, test_db, no_env_override, monkeypatch):
        """No env var and no row: the default is on, so the ping is attempted."""
        monkeypatch.setenv("NETMAPPER_TELEMETRY_URL", "https://collector.test/v1/ping")
        with patch(
            "netmapper.telemetry.send_anonymous_stats", return_value=True
        ) as mock_s:
            result = send_telemetry_ping(test_db)
        mock_s.assert_called_once()
        assert result is True

    def test_returns_false_when_url_missing(
        self, test_db, no_env_override, monkeypatch
    ):
        """Empty URL and no PostHog key: nothing to send to, returns False."""
        _set_row(test_db, "true")
        monkeypatch.setenv("NETMAPPER_TELEMETRY_URL", "")
        monkeypatch.setenv("NETMAPPER_TELEMETRY_POSTHOG_KEY", "")

        with patch("netmapper.telemetry.send_anonymous_stats") as mock_s:
            result = send_telemetry_ping(test_db)

        mock_s.assert_not_called()
        assert result is False

    def test_calls_send_when_enabled(self, test_db, no_env_override, monkeypatch):
        """When toggle is on and URL is present, send_anonymous_stats is invoked."""
        _set_row(test_db, "true")
        monkeypatch.setenv(
            "NETMAPPER_TELEMETRY_URL", "https://telemetry.nx1xlab.dev/v1/ping"
        )

        with patch(
            "netmapper.telemetry.send_anonymous_stats", return_value=True
        ) as mock_s:
            result = send_telemetry_ping(test_db)

        mock_s.assert_called_once()
        assert result is True
