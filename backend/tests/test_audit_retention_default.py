"""Regression tests: audit retention must not drop from 90 to 30 days.

Retention resolves from ``NETMAPPER_AUDIT_RETENTION_DAYS``, then the
``LogSetting.retention_days`` row, then ``DEFAULT_RETENTION_DAYS`` (90).
The row used to default to 30 days. Opening ``GET /admin/log-settings``
created the row, so audit retention dropped from the documented 90 days
to 30 days without any admin choice. Migration 0017 seeded the same
30-day row on every Postgres install.

These tests pin the fix: an untouched row matches the 90-day default,
and a value an admin saves still wins.
"""

from __future__ import annotations

import pytest

from netmapper import audit_retention
from netmapper.database import LogSetting


@pytest.fixture(autouse=True)
def _no_env_override(monkeypatch):
    monkeypatch.delenv("NETMAPPER_AUDIT_RETENTION_DAYS", raising=False)


def _drop_log_setting_row(db) -> None:
    db.query(LogSetting).delete()
    db.commit()


class TestRetentionDefaultSurvivesLogSettingsPage:
    def test_opening_log_settings_keeps_90_day_audit_retention(
        self, client, test_db, auth_headers
    ):
        _drop_log_setting_row(test_db)
        assert audit_retention._get_retention_days(test_db)[0] == 90

        # An admin only opens the page; nothing is saved.
        resp = client.get("/admin/log-settings", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json()["retention_days"] == 90

        test_db.expire_all()
        days, _source = audit_retention._get_retention_days(test_db)
        assert days == audit_retention.DEFAULT_RETENTION_DAYS == 90

        resp = client.get("/admin/audit-log/retention", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json()["retention_days"] == 90

    def test_model_default_matches_audit_default(self, test_db):
        _drop_log_setting_row(test_db)
        row = LogSetting(id=1, level="INFO")
        test_db.add(row)
        test_db.commit()
        test_db.refresh(row)
        assert row.retention_days == audit_retention.DEFAULT_RETENTION_DAYS

    def test_saved_admin_value_still_wins(self, client, test_db, auth_headers):
        _drop_log_setting_row(test_db)
        resp = client.patch(
            "/admin/log-settings",
            json={"retention_days": 30},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["retention_days"] == 30

        test_db.expire_all()
        assert audit_retention._get_retention_days(test_db) == (30, "db")


class TestPruneEndpointReportsEffectiveRetention:
    def test_prune_response_uses_env_override(
        self, client, test_db, auth_headers, monkeypatch
    ):
        monkeypatch.setenv("NETMAPPER_AUDIT_RETENTION_DAYS", "400")
        resp = client.post("/admin/audit-log/prune", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json()["retention_days"] == 400

    def test_prune_response_uses_default_without_row(
        self, client, test_db, auth_headers
    ):
        _drop_log_setting_row(test_db)
        resp = client.post("/admin/audit-log/prune", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json()["retention_days"] == 90
