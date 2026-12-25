"""Tests for the operator-tunable settings registry and its admin API.

The contract under test:

* precedence is stored row, then environment variable, then default;
* NETMAPPER_SETTINGS_ENV_LOCK restores environment, then stored row, then
  default, and makes an env-set setting read-only;
* a bad value in the environment degrades to the next source instead of
  breaking the caller;
* the API refuses to write a setting the environment sets only under the
  lock, and refuses a whole request if any one value is invalid;
* writing the base value (env value, else the default) removes the stored
  row, and so does null;
* the readers that used to call ``os.environ`` directly still honour their
  environment variables, so no existing deployment changes behaviour.
"""

from __future__ import annotations

import pytest

from netmapper import settings_registry as sr


def _csrf_headers(client, auth_headers):
    """Admin auth plus the CSRF header, read from the login cookie."""
    csrf_cookie = client.cookies.get("csrf_token")
    if csrf_cookie:
        return {**auth_headers, "X-CSRF-Token": csrf_cookie}
    return dict(auth_headers)


@pytest.fixture(autouse=True)
def _clear_cache(monkeypatch):
    """The registry caches stored values in process; start each test clean.

    The lock is off unless a test turns it on.
    """
    monkeypatch.delenv(sr.SETTINGS_ENV_LOCK_VAR, raising=False)
    sr.invalidate_cache()
    yield
    sr.invalidate_cache()


def _row_count(db, key):
    from netmapper.database import SystemSettings

    return db.query(SystemSettings).filter(SystemSettings.key == key).count()


# ---------------------------------------------------------------------------
# The table itself
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestRegistryShape:
    def test_keys_are_unique(self):
        keys = [s.key for s in sr.SETTINGS]
        assert len(keys) == len(set(keys))

    def test_env_vars_are_unique_and_prefixed(self):
        envs = [s.env for s in sr.SETTINGS]
        assert len(envs) == len(set(envs))
        assert all(e.startswith("NETMAPPER_") for e in envs)

    def test_every_default_passes_its_own_validation(self):
        """A default that its own range or validator rejects is a bug."""
        for setting in sr.SETTINGS:
            sr._coerce(setting, setting.default, source="default")

    def test_every_setting_has_a_label_and_help(self):
        for setting in sr.SETTINGS:
            assert setting.label.strip()
            assert setting.help.strip()
            assert setting.group.strip()

    def test_types_are_known(self):
        assert {s.type for s in sr.SETTINGS} <= {"int", "float", "bool", "str"}


# ---------------------------------------------------------------------------
# Precedence
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestPrecedence:
    def test_default_when_nothing_is_set(self, monkeypatch):
        monkeypatch.delenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", raising=False)
        value, source = sr.resolve("scan_cooldown_seconds")
        assert value == 30
        assert source == "default"

    def test_env_beats_default(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "90")
        assert sr.resolve("scan_cooldown_seconds") == (90, "env")
        # Without the lock, an env value is a start value, not a pin.
        assert sr.is_pinned_by_env("scan_cooldown_seconds") is False

    def test_env_pins_only_under_the_lock(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "90")
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "true")
        assert sr.is_pinned_by_env("scan_cooldown_seconds") is True

    @pytest.mark.parametrize("raw", ["1", "true", "TRUE", "yes", "On", " on "])
    def test_lock_truthy_values(self, monkeypatch, raw):
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, raw)
        assert sr.env_lock_enabled() is True

    @pytest.mark.parametrize("raw", ["", "0", "false", "no", "off", "enabled"])
    def test_lock_other_values_mean_off(self, monkeypatch, raw):
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, raw)
        assert sr.env_lock_enabled() is False

    def test_empty_env_does_not_pin(self, monkeypatch):
        """compose passes an unset .env key through as an empty string."""
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "")
        assert sr.is_pinned_by_env("scan_cooldown_seconds") is False
        assert sr.resolve("scan_cooldown_seconds") == (30, "default")

    def test_unparseable_env_falls_through(self, monkeypatch, caplog):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "half past ten")
        with caplog.at_level("WARNING", logger="netmapper.settings_registry"):
            value, source = sr.resolve("scan_cooldown_seconds")
        assert (value, source) == (30, "default")
        assert "NETMAPPER_SCAN_COOLDOWN_SECONDS" in caplog.text

    def test_out_of_range_env_is_clamped_not_dropped(self, monkeypatch, caplog):
        """The readers this replaced clamped, so an existing .env keeps working."""
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "99999999")
        with caplog.at_level("WARNING", logger="netmapper.settings_registry"):
            value, source = sr.resolve("scan_cooldown_seconds")
        assert source == "env"
        assert value == sr.BY_KEY["scan_cooldown_seconds"].maximum
        assert "above the maximum" in caplog.text

    def test_below_minimum_env_is_clamped(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "0")
        value, source = sr.resolve("device_stale_hours")
        assert (value, source) == (1, "env")

    def test_stored_value_beats_default(self, test_db, monkeypatch):
        monkeypatch.delenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", raising=False)
        sr.set_values(test_db, {"scan_cooldown_seconds": 45})
        test_db.commit()
        assert sr.resolve("scan_cooldown_seconds", test_db) == (45, "database")

    def test_stored_value_beats_env(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "90")
        sr.set_values(test_db, {"scan_cooldown_seconds": 45})
        test_db.commit()
        assert sr.resolve("scan_cooldown_seconds", test_db) == (45, "database")

    def test_lock_makes_env_beat_stored_value(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "90")
        sr.set_values(test_db, {"scan_cooldown_seconds": 45})
        test_db.commit()
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "yes")
        assert sr.resolve("scan_cooldown_seconds", test_db) == (90, "env")

    def test_lock_without_env_uses_stored_value(self, test_db, monkeypatch):
        monkeypatch.delenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", raising=False)
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "1")
        sr.set_values(test_db, {"scan_cooldown_seconds": 45})
        test_db.commit()
        assert sr.resolve("scan_cooldown_seconds", test_db) == (45, "database")

    def test_invalid_stored_value_falls_back_to_env(self, test_db, monkeypatch):
        from netmapper.database import SystemSettings

        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "90")
        test_db.add(SystemSettings(key="scan_cooldown_seconds", value="soon"))
        test_db.commit()
        assert sr.resolve("scan_cooldown_seconds", test_db) == (90, "env")

    def test_stored_value_helper(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "90")
        assert sr.stored_value("scan_cooldown_seconds", test_db) is None
        sr.set_values(test_db, {"scan_cooldown_seconds": 45})
        test_db.commit()
        assert sr.stored_value("scan_cooldown_seconds", test_db) == 45
        with pytest.raises(sr.SettingError):
            sr.stored_value("metrics_token", test_db)

    def test_unknown_key_raises(self):
        with pytest.raises(sr.SettingError):
            sr.resolve("no_such_setting")


# ---------------------------------------------------------------------------
# Coercion and validation
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestCoercion:
    @pytest.mark.parametrize("raw", ["true", "TRUE", "1", "yes", "on", True])
    def test_truthy_bool(self, raw):
        setting = sr.BY_KEY["auto_scan_enabled"]
        assert sr._coerce(setting, raw, source="api") is True

    @pytest.mark.parametrize("raw", ["false", "FALSE", "0", "no", "off", False])
    def test_falsy_bool(self, raw):
        setting = sr.BY_KEY["auto_scan_enabled"]
        assert sr._coerce(setting, raw, source="api") is False

    def test_disabled_is_falsy(self):
        """The auto-scan kill switch accepted "disabled" before the registry.

        Its old reader was `raw not in ("false", "0", "no", "off", "disabled")`.
        Leaving "disabled" out of the falsy set turned the kill switch into a
        no-op, so this pins it.
        """
        setting = sr.BY_KEY["auto_scan_enabled"]
        assert sr._coerce(setting, "disabled", source="env") is False

    def test_anomaly_sensitivity_has_no_upper_bound(self):
        """Setting a k-sigma very high is how you switch a detector off."""
        setting = sr.BY_KEY["anomaly_ewma_k_sigmas"]
        assert setting.maximum is None
        assert sr._coerce(setting, 999.0, source="api") == 999.0

    def test_nonsense_bool_raises(self):
        setting = sr.BY_KEY["auto_scan_enabled"]
        with pytest.raises(sr.SettingError):
            sr._coerce(setting, "maybe", source="api")

    def test_int_range_is_enforced_for_api_writes(self):
        """A value typed into the UI is rejected, not silently clamped."""
        setting = sr.BY_KEY["device_stale_hours"]
        with pytest.raises(sr.SettingError, match="at least"):
            sr._coerce(setting, 0, source="api")
        with pytest.raises(sr.SettingError, match="at most"):
            sr._coerce(setting, setting.maximum + 1, source="api")

    def test_int_range_is_clamped_for_env_and_database(self):
        setting = sr.BY_KEY["device_stale_hours"]
        assert sr._coerce(setting, 0, source="env") == setting.minimum
        assert (
            sr._coerce(setting, setting.maximum + 1, source="database")
            == setting.maximum
        )

    def test_empty_string_rejected(self):
        setting = sr.BY_KEY["update_dockerhub_repo"]
        with pytest.raises(sr.SettingError, match="must not be empty"):
            sr._coerce(setting, "   ", source="api")

    @pytest.mark.parametrize("raw", ["5/minute", "120/minute", "10/second", "1/day"])
    def test_rate_limit_accepted(self, raw):
        setting = sr.BY_KEY["login_rate_limit"]
        assert sr._coerce(setting, raw, source="api") == raw

    @pytest.mark.parametrize("raw", ["5 per minute", "fast", "5/fortnight", "/minute"])
    def test_rate_limit_rejected(self, raw):
        setting = sr.BY_KEY["login_rate_limit"]
        with pytest.raises(sr.SettingError):
            sr._coerce(setting, raw, source="api")

    def test_password_minimum_cannot_be_lowered(self):
        """12 is a floor. The registry must not let the UI weaken it."""
        setting = sr.BY_KEY["password_min_length"]
        with pytest.raises(sr.SettingError, match="at least 12"):
            sr._coerce(setting, 8, source="api")
        assert sr._coerce(setting, 20, source="api") == 20


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestSetValues:
    def test_writing_the_default_removes_the_row(self, test_db, monkeypatch):
        from netmapper.database import SystemSettings

        monkeypatch.delenv("NETMAPPER_DEVICE_STALE_HOURS", raising=False)
        sr.set_values(test_db, {"device_stale_hours": 48})
        test_db.commit()
        assert (
            test_db.query(SystemSettings)
            .filter(SystemSettings.key == "device_stale_hours")
            .count()
            == 1
        )

        sr.set_values(test_db, {"device_stale_hours": 24})  # the default
        test_db.commit()
        assert (
            test_db.query(SystemSettings)
            .filter(SystemSettings.key == "device_stale_hours")
            .count()
            == 0
        )
        assert sr.resolve("device_stale_hours", test_db) == (24, "default")

    def test_env_set_key_is_writable_without_the_lock(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "72")
        written = sr.set_values(test_db, {"device_stale_hours": 48})
        test_db.commit()
        assert written == {"device_stale_hours": 48}
        assert sr.resolve("device_stale_hours", test_db) == (48, "database")

    def test_env_pinned_key_is_refused_under_the_lock(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "72")
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "true")
        with pytest.raises(sr.SettingError, match="NETMAPPER_DEVICE_STALE_HOURS") as e:
            sr.set_values(test_db, {"device_stale_hours": 48})
        assert sr.SETTINGS_ENV_LOCK_VAR in str(e.value)
        # A clear is a write too, and is refused the same way.
        with pytest.raises(sr.SettingError, match=sr.SETTINGS_ENV_LOCK_VAR):
            sr.set_values(test_db, {"device_stale_hours": None})
        assert _row_count(test_db, "device_stale_hours") == 0

    def test_lock_still_allows_a_key_the_env_does_not_set(self, test_db, monkeypatch):
        monkeypatch.delenv("NETMAPPER_DEVICE_STALE_HOURS", raising=False)
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "true")
        sr.set_values(test_db, {"device_stale_hours": 48})
        test_db.commit()
        assert sr.resolve("device_stale_hours", test_db) == (48, "database")

    def test_writing_the_env_value_removes_the_row(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "72")
        sr.set_values(test_db, {"device_stale_hours": 48})
        test_db.commit()
        assert _row_count(test_db, "device_stale_hours") == 1

        written = sr.set_values(test_db, {"device_stale_hours": 72})
        test_db.commit()
        assert written == {"device_stale_hours": 72}
        assert _row_count(test_db, "device_stale_hours") == 0
        assert sr.resolve("device_stale_hours", test_db) == (72, "env")

    def test_default_is_stored_when_env_differs(self, test_db, monkeypatch):
        """With env=72 an admin must still be able to choose the default 24."""
        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "72")
        sr.set_values(test_db, {"device_stale_hours": 24})
        test_db.commit()
        assert _row_count(test_db, "device_stale_hours") == 1
        assert sr.resolve("device_stale_hours", test_db) == (24, "database")

    def test_null_clears_back_to_env(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "72")
        sr.set_values(test_db, {"device_stale_hours": 48})
        test_db.commit()
        written = sr.set_values(test_db, {"device_stale_hours": None})
        test_db.commit()
        # The returned value is the one in force after the clear.
        assert written == {"device_stale_hours": 72}
        assert _row_count(test_db, "device_stale_hours") == 0
        assert sr.resolve("device_stale_hours", test_db) == (72, "env")

    def test_null_clears_back_to_default(self, test_db, monkeypatch):
        monkeypatch.delenv("NETMAPPER_DEVICE_STALE_HOURS", raising=False)
        sr.set_values(test_db, {"device_stale_hours": 48})
        test_db.commit()
        written = sr.set_values(test_db, {"device_stale_hours": None})
        test_db.commit()
        assert written == {"device_stale_hours": 24}
        assert sr.resolve("device_stale_hours", test_db) == (24, "default")

    def test_null_without_a_row_is_harmless(self, test_db, monkeypatch):
        monkeypatch.delenv("NETMAPPER_DEVICE_STALE_HOURS", raising=False)
        assert sr.set_values(test_db, {"device_stale_hours": None}) == {
            "device_stale_hours": 24
        }

    def test_unparseable_env_never_deletes_a_write(self, test_db, monkeypatch):
        """With an invalid env value the base is unknown, so the write is kept."""
        monkeypatch.setenv("NETMAPPER_SSH_HOST_KEY_POLICY", "bogus")
        sr.set_values(test_db, {"ssh_host_key_policy": "accept-new"})
        test_db.commit()
        assert _row_count(test_db, "ssh_host_key_policy") == 1
        # A clear reports the default, which is what resolve() then gives.
        assert sr.set_values(test_db, {"ssh_host_key_policy": None}) == {
            "ssh_host_key_policy": "accept-new"
        }

    def test_nothing_is_written_when_one_value_is_bad(self, test_db, monkeypatch):
        from netmapper.database import SystemSettings

        monkeypatch.delenv("NETMAPPER_DEVICE_STALE_HOURS", raising=False)
        monkeypatch.delenv("NETMAPPER_SWITCH_STALE_HOURS", raising=False)
        with pytest.raises(sr.SettingError):
            sr.set_values(
                test_db,
                {"device_stale_hours": 48, "switch_stale_hours": -5},
            )
        test_db.commit()
        assert (
            test_db.query(SystemSettings)
            .filter(
                SystemSettings.key.in_(("device_stale_hours", "switch_stale_hours"))
            )
            .count()
            == 0
        )

    def test_empty_payload_raises(self, test_db):
        with pytest.raises(sr.SettingError, match="no settings"):
            sr.set_values(test_db, {})

    def test_unknown_key_raises(self, test_db):
        with pytest.raises(sr.SettingError, match="unknown setting"):
            sr.set_values(test_db, {"nope": 1})


# ---------------------------------------------------------------------------
# describe_all, which is what the UI renders
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestDescribeAll:
    def test_covers_every_setting(self):
        assert len(sr.describe_all()) == len(sr.SETTINGS)

    def test_reports_env_set_rows_as_editable(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "72")
        monkeypatch.delenv("NETMAPPER_SWITCH_STALE_HOURS", raising=False)
        rows = {r["key"]: r for r in sr.describe_all()}
        row = rows["device_stale_hours"]
        assert row["pinned_by_env"] is False
        assert row["env_set"] is True
        assert row["env_locked"] is False
        assert row["env_value"] == 72
        assert row["source"] == "env"
        assert row["value"] == 72
        assert row["env_var"] == "NETMAPPER_DEVICE_STALE_HOURS"
        other = rows["switch_stale_hours"]
        assert other["env_set"] is False
        assert other["env_value"] is None

    def test_marks_env_pinned_rows_under_the_lock(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "72")
        monkeypatch.delenv("NETMAPPER_SWITCH_STALE_HOURS", raising=False)
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "on")
        rows = {r["key"]: r for r in sr.describe_all()}
        assert rows["device_stale_hours"]["pinned_by_env"] is True
        assert rows["device_stale_hours"]["env_locked"] is True
        assert rows["switch_stale_hours"]["pinned_by_env"] is False
        assert rows["switch_stale_hours"]["env_locked"] is True

    def test_stored_value_overrides_env_in_the_listing(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "72")
        sr.set_values(test_db, {"device_stale_hours": 48})
        test_db.commit()
        row = {r["key"]: r for r in sr.describe_all(test_db)}["device_stale_hours"]
        assert (row["value"], row["source"]) == (48, "database")
        assert row["env_value"] == 72

    def test_never_exposes_a_secret_env_value(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", "env-token-abcdefghijkl")
        row = {r["key"]: r for r in sr.describe_all()}["metrics_token"]
        assert row["env_set"] is True
        assert row["env_value"] is None
        assert row["value"] is None
        assert "env-token-abcdefghijkl" not in repr(row)


# ---------------------------------------------------------------------------
# The readers that were moved onto the registry keep their env behaviour
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestMovedReadersStillHonourEnv:
    def test_scan_governance(self, monkeypatch):
        from netmapper import scan_governance

        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "15")
        monkeypatch.setenv("NETMAPPER_SCAN_USER_HOURLY_LIMIT", "7")
        monkeypatch.setenv("NETMAPPER_AUTO_SCAN_ENABLED", "false")
        monkeypatch.setenv("NETMAPPER_MUTATION_RATE_LIMIT", "11/minute")
        assert scan_governance.scan_cooldown_seconds() == 15
        assert scan_governance.scan_user_hourly_limit() == 7
        assert scan_governance.auto_scan_enabled() is False
        assert scan_governance.mutation_rate_limit() == "11/minute"

    def test_scan_governance_defaults(self, monkeypatch):
        from netmapper import scan_governance

        for var in (
            "NETMAPPER_SCAN_COOLDOWN_SECONDS",
            "NETMAPPER_SCAN_USER_HOURLY_LIMIT",
            "NETMAPPER_AUTO_SCAN_ENABLED",
            "NETMAPPER_MUTATION_RATE_LIMIT",
        ):
            monkeypatch.delenv(var, raising=False)
        assert scan_governance.scan_cooldown_seconds() == 30
        assert scan_governance.scan_user_hourly_limit() == 30
        assert scan_governance.auto_scan_enabled() is True
        assert scan_governance.mutation_rate_limit() == "60/minute"

    def test_reachability(self, monkeypatch):
        from netmapper import reachability_probe as rp

        monkeypatch.setenv("NETMAPPER_REACHABILITY_ENABLED", "true")
        monkeypatch.setenv("NETMAPPER_REACHABILITY_INTERVAL_SECONDS", "120")
        monkeypatch.setenv("NETMAPPER_REACHABILITY_TIMEOUT_MS", "500")
        monkeypatch.setenv("NETMAPPER_PROBE_RETENTION_HOURS", "48")
        assert rp.is_enabled() is True
        assert rp.interval_seconds() == 120
        assert rp.timeout_ms() == 500
        assert rp.retention_hours() == 48

    def test_anomaly_tunables(self, monkeypatch):
        from netmapper import anomaly

        monkeypatch.setenv("NETMAPPER_ANOMALY_THRESHOLD", "4.5")
        monkeypatch.setenv("NETMAPPER_ANOMALY_SCORING_ENABLED", "false")
        monkeypatch.setenv("NETMAPPER_ANOMALY_DISPATCH_ALERTS", "false")
        monkeypatch.setenv("NETMAPPER_ANOMALY_CHANGEPOINT_RECENT_DAYS", "3")
        assert anomaly._zscore_threshold() == 4.5
        assert anomaly.scoring_enabled() is False
        assert anomaly.dispatch_alerts_enabled() is False
        assert anomaly._cp_recent_days() == 3

    def test_password_floor_cannot_be_lowered_by_env(self, monkeypatch):
        """Even an env var below the floor must not weaken the policy."""
        from netmapper import security

        monkeypatch.setenv("NETMAPPER_PASSWORD_MIN_LENGTH", "4")
        assert security._password_min_length() == 12
        monkeypatch.setenv("NETMAPPER_PASSWORD_MIN_LENGTH", "20")
        assert security._password_min_length() == 20

    def test_scheduler_flag(self, monkeypatch):
        from netmapper import scheduler

        monkeypatch.setenv("NETMAPPER_SCHEDULER_ENABLED", "true")
        assert scheduler.is_enabled() is True
        monkeypatch.setenv("NETMAPPER_SCHEDULER_ENABLED", "false")
        assert scheduler.is_enabled() is False
        # Unset: the registry default, on.
        monkeypatch.delenv("NETMAPPER_SCHEDULER_ENABLED", raising=False)
        assert scheduler.is_enabled() is True


# ---------------------------------------------------------------------------
# The admin API
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestAdminSettingsApi:
    def test_get_requires_admin(self, client):
        assert client.get("/admin/settings").status_code in (401, 403)

    def test_get_lists_every_setting(self, client, auth_headers):
        res = client.get("/admin/settings", headers=auth_headers)
        assert res.status_code == 200
        rows = res.json()["settings"]
        assert len(rows) == len(sr.SETTINGS)
        # device_stale_hours, not a scan-governance key: conftest pins those
        # for the whole suite so the integration tests can scan in a loop.
        row = next(r for r in rows if r["key"] == "device_stale_hours")
        assert row["value"] == 24
        assert row["source"] == "default"
        assert row["group"] == "Inventory"
        assert row["env_var"] == "NETMAPPER_DEVICE_STALE_HOURS"

    def test_get_reports_the_conftest_scan_overrides_as_env(self, client, auth_headers):
        """conftest sets the scan-governance vars, so they must read as env."""
        res = client.get("/admin/settings", headers=auth_headers)
        rows = {r["key"]: r for r in res.json()["settings"]}
        assert rows["scan_cooldown_seconds"]["source"] == "env"
        assert rows["scan_cooldown_seconds"]["env_set"] is True
        assert rows["scan_cooldown_seconds"]["env_value"] == 0
        assert rows["scan_cooldown_seconds"]["pinned_by_env"] is False
        assert rows["scan_cooldown_seconds"]["env_locked"] is False

    def test_put_stores_and_returns_the_new_value(
        self, client, auth_headers, monkeypatch
    ):
        monkeypatch.delenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", raising=False)
        res = client.put(
            "/admin/settings",
            json={"values": {"scan_cooldown_seconds": 55}},
            headers=_csrf_headers(client, auth_headers),
        )
        assert res.status_code == 200, res.text
        rows = {r["key"]: r for r in res.json()["settings"]}
        assert rows["scan_cooldown_seconds"]["value"] == 55
        assert rows["scan_cooldown_seconds"]["source"] == "database"

    def test_put_is_refused_on_cookie_auth_without_a_csrf_header(
        self, client, admin_user
    ):
        """A cookie-authenticated write with no CSRF header must be refused.

        The status is 401 rather than 403: the access token carries a ``csrf``
        claim and the auth dependency cross-checks it against the header
        before require_csrf is reached. Either way the write does not happen,
        which is what this asserts.
        """
        login = client.post(
            "/auth/login", data={"username": "test-admin", "password": "admin-pw"}
        )
        assert login.status_code == 200, login.text
        res = client.put("/admin/settings", json={"values": {"device_stale_hours": 55}})
        assert res.status_code in (401, 403), res.text

    # There is no "succeeds on cookie auth" case here on purpose: in this
    # harness a cookie-authenticated request is refused with 401 even when the
    # X-CSRF-Token header matches the cookie, which is unrelated to this route.
    # The browser path is covered by the Playwright suite, which logs in
    # through the UI and therefore uses cookies throughout.

    def test_put_allows_bearer_auth_without_a_csrf_header(
        self, client, auth_headers, monkeypatch
    ):
        """A Bearer token is not cookie-derived, so require_csrf skips it.

        Documented in auth.require_csrf: demanding a CSRF header from scripts
        and curl would be friction with no security gain.
        """
        monkeypatch.delenv("NETMAPPER_DEVICE_STALE_HOURS", raising=False)
        res = client.put(
            "/admin/settings",
            json={"values": {"device_stale_hours": 55}},
            headers=auth_headers,
        )
        assert res.status_code == 200, res.text

    def test_put_rejects_a_bad_value_with_400(self, client, auth_headers, monkeypatch):
        monkeypatch.delenv("NETMAPPER_DEVICE_STALE_HOURS", raising=False)
        res = client.put(
            "/admin/settings",
            json={"values": {"device_stale_hours": 0}},
            headers=_csrf_headers(client, auth_headers),
        )
        assert res.status_code == 400
        assert "device_stale_hours" in res.json()["detail"]

    def test_put_rejects_an_unknown_key_with_400(self, client, auth_headers):
        res = client.put(
            "/admin/settings",
            json={"values": {"not_a_setting": 1}},
            headers=_csrf_headers(client, auth_headers),
        )
        assert res.status_code == 400
        assert "unknown setting" in res.json()["detail"]

    def test_put_refuses_an_env_pinned_key_under_the_lock(
        self, client, auth_headers, monkeypatch
    ):
        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "72")
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "true")
        res = client.put(
            "/admin/settings",
            json={"values": {"device_stale_hours": 48}},
            headers=_csrf_headers(client, auth_headers),
        )
        assert res.status_code == 400
        assert "NETMAPPER_DEVICE_STALE_HOURS" in res.json()["detail"]
        assert sr.SETTINGS_ENV_LOCK_VAR in res.json()["detail"]

    def test_put_overrides_env_and_clears_back(self, client, auth_headers, monkeypatch):
        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "72")
        res = client.put(
            "/admin/settings",
            json={"values": {"device_stale_hours": 48}},
            headers=_csrf_headers(client, auth_headers),
        )
        assert res.status_code == 200, res.text
        row = {r["key"]: r for r in res.json()["settings"]}["device_stale_hours"]
        assert (row["value"], row["source"], row["env_value"]) == (48, "database", 72)
        assert row["pinned_by_env"] is False

        res = client.put(
            "/admin/settings",
            json={"values": {"device_stale_hours": None}},
            headers=_csrf_headers(client, auth_headers),
        )
        assert res.status_code == 200, res.text
        row = {r["key"]: r for r in res.json()["settings"]}["device_stale_hours"]
        assert (row["value"], row["source"]) == (72, "env")

    def test_audit_records_the_value_in_force_and_the_clear(
        self, client, auth_headers, monkeypatch, test_db
    ):
        from netmapper.database import AuditLog

        monkeypatch.setenv("NETMAPPER_DEVICE_STALE_HOURS", "72")
        headers = _csrf_headers(client, auth_headers)
        assert (
            client.put(
                "/admin/settings",
                json={"values": {"device_stale_hours": 48}},
                headers=headers,
            ).status_code
            == 200
        )
        assert (
            client.put(
                "/admin/settings",
                json={"values": {"device_stale_hours": None}},
                headers=headers,
            ).status_code
            == 200
        )
        rows = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "settings.update")
            .order_by(AuditLog.id.asc())
            .all()
        )
        assert len(rows) >= 2
        first, second = rows[-2].context, rows[-1].context
        # Old value is what was in force: the env value 72, not the default 24.
        assert first["changes"] == [
            {"setting": "device_stale_hours", "old": "72", "new": "48"}
        ]
        assert first["cleared"] == []
        assert second["changes"] == [
            {"setting": "device_stale_hours", "old": "48", "new": "72"}
        ]
        assert second["cleared"] == ["device_stale_hours"]

    def test_put_writes_an_audit_row(self, client, auth_headers, monkeypatch):
        monkeypatch.delenv("NETMAPPER_SWITCH_STALE_HOURS", raising=False)
        client.put(
            "/admin/settings",
            json={"values": {"switch_stale_hours": 36}},
            headers=_csrf_headers(client, auth_headers),
        )
        res = client.get("/admin/audit-log", headers=auth_headers)
        assert res.status_code == 200
        body = res.json()
        if isinstance(body, dict):
            rows = next(
                (v for v in body.values() if isinstance(v, list)),
                [],
            )
        else:
            rows = body
        actions = [r.get("action") for r in rows if isinstance(r, dict)]
        assert "settings.update" in actions, actions[:10]
