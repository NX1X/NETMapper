"""Tests for the scan scope: ``switch_ids`` on POST /scan.

Covers:
* No body, null and an empty list scan all active switches (scope NULL).
* A list scans only those switches; duplicates are removed; the stored
  scope is sorted.
* Unknown ids return 404, disabled switches 400, bad ids 422; none of
  these write a scan record or an audit row.
* The scope is on the scan record, the scan.trigger audit rows,
  GET /scans/{id} and GET /scan-history.
* The scheduler path (``_run_scan`` with switch_ids) stores its scope.
* A scoped scan counts against the cooldown and takes the global lock.
* Migration 0060 upgrade and downgrade.
"""

from __future__ import annotations

import importlib.util
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

from netmapper.database import AuditLog, ScanHistory, Switch

# ============================================
# Helpers
# ============================================


def _switch(db, name, ip, active=True):
    """Add a switch and return its id.

    The background scan closes the shared test session, which detaches every
    ORM object, so the tests keep plain ids.
    """
    sw = Switch(
        name=name,
        ip_address=ip,
        username="admin",
        password="pw",
        device_type="hp_comware",
        is_active=active,
    )
    db.add(sw)
    db.commit()
    return sw.id


def _mock_scanner(mock_factory):
    scanner = mock_factory.create.return_value
    scanner.get_device_info.return_value = {}
    scanner.get_lldp_neighbors.return_value = []
    scanner.scan.return_value = []
    return scanner


def _post_scan(client, test_db, headers, **kwargs):
    with patch("netmapper.main.SessionLocal", return_value=test_db):
        return client.post("/scan", headers=headers, **kwargs)


def _history(test_db, scan_id):
    test_db.expire_all()
    return test_db.query(ScanHistory).filter(ScanHistory.scan_id == scan_id).one()


def _trigger_audits(test_db, action="scan.trigger"):
    test_db.expire_all()
    return (
        test_db.query(AuditLog)
        .filter(AuditLog.action == action)
        .order_by(AuditLog.id)
        .all()
    )


# ============================================
# POST /scan - scope
# ============================================


@pytest.mark.integration
class TestScanScope:
    @patch("netmapper.main.ScannerFactory")
    def test_no_body_scans_all_active(
        self, mock_factory, client, test_db, auth_headers
    ):
        _mock_scanner(mock_factory)
        _switch(test_db, "SW1", "10.0.0.1")
        _switch(test_db, "SW2", "10.0.0.2")
        _switch(test_db, "OFF", "10.0.0.3", active=False)

        resp = _post_scan(client, test_db, auth_headers)

        assert resp.status_code == 202, resp.text
        row = _history(test_db, resp.json()["scan_id"])
        assert row.switch_ids is None
        assert row.switch_count == 2
        audits = _trigger_audits(test_db)
        assert len(audits) == 1, "one scan.trigger audit row expected"
        assert audits[0].context.get("switch_ids") is None
        done = _trigger_audits(test_db, "scan.complete")
        assert len(done) == 1
        assert done[0].context.get("switch_ids") is None

    @pytest.mark.parametrize("body", [{}, {"switch_ids": None}, {"switch_ids": []}])
    @patch("netmapper.main.ScannerFactory")
    def test_empty_scope_means_all(
        self, mock_factory, body, client, test_db, auth_headers
    ):
        _mock_scanner(mock_factory)
        _switch(test_db, "SW1", "10.0.0.1")
        _switch(test_db, "SW2", "10.0.0.2")

        resp = _post_scan(client, test_db, auth_headers, json=body)

        assert resp.status_code == 202, resp.text
        row = _history(test_db, resp.json()["scan_id"])
        assert row.switch_ids is None
        assert row.switch_count == 2

    @patch("netmapper.main.ScannerFactory")
    def test_scope_scans_only_listed_switches(
        self, mock_factory, client, test_db, auth_headers
    ):
        _mock_scanner(mock_factory)
        sw1 = _switch(test_db, "SW1", "10.0.0.1")
        sw2 = _switch(test_db, "SW2", "10.0.0.2")
        sw3 = _switch(test_db, "SW3", "10.0.0.3")

        resp = _post_scan(
            client,
            test_db,
            auth_headers,
            json={"switch_ids": [sw3, sw1, sw3]},
        )

        assert resp.status_code == 202, resp.text
        scan_id = resp.json()["scan_id"]
        row = _history(test_db, scan_id)
        assert row.switch_ids == sorted([sw1, sw3])
        assert row.switch_count == 2
        assert row.switches_done == 2
        assert row.status == "success"
        # The scanner was built only for the switches in scope.
        hosts = {call.kwargs["host"] for call in mock_factory.create.call_args_list}
        assert hosts == {"10.0.0.1", "10.0.0.3"}
        test_db.expire_all()
        assert test_db.get(Switch, sw2).last_scan is None

        audits = _trigger_audits(test_db) + _trigger_audits(test_db, "scan.complete")
        assert [a.action for a in audits] == ["scan.trigger", "scan.complete"]
        for audit in audits:
            assert audit.context["switch_ids"] == sorted([sw1, sw3])
            assert audit.context["scan_id"] == scan_id

    def test_unknown_id_returns_404_and_records_nothing(
        self, client, test_db, auth_headers
    ):
        sw1 = _switch(test_db, "SW1", "10.0.0.1")

        resp = _post_scan(
            client, test_db, auth_headers, json={"switch_ids": [sw1, 9999, 8888]}
        )

        assert resp.status_code == 404, resp.text
        assert resp.json()["detail"] == "Switch not found: 8888, 9999"
        test_db.expire_all()
        assert test_db.query(ScanHistory).count() == 0
        assert _trigger_audits(test_db) == []

    def test_disabled_switch_returns_400(self, client, test_db, auth_headers):
        sw1 = _switch(test_db, "SW1", "10.0.0.1")
        off = _switch(test_db, "core-off", "10.0.0.9", active=False)

        resp = _post_scan(
            client, test_db, auth_headers, json={"switch_ids": [sw1, off]}
        )

        assert resp.status_code == 400, resp.text
        assert resp.json()["detail"] == (
            f"Switch is disabled and cannot be scanned: core-off (id {off})"
        )
        test_db.expire_all()
        assert test_db.query(ScanHistory).count() == 0
        assert _trigger_audits(test_db) == []

    @pytest.mark.parametrize(
        "body",
        [
            {"switch_ids": [0]},
            {"switch_ids": [-3]},
            {"switch_ids": ["abc"]},
            {"switch_ids": list(range(1, 1002))},
        ],
    )
    def test_bad_ids_return_422(self, body, client, test_db, auth_headers):
        resp = _post_scan(client, test_db, auth_headers, json=body)

        assert resp.status_code == 422, resp.text
        test_db.expire_all()
        assert test_db.query(ScanHistory).count() == 0

    def test_viewer_cannot_scan_a_switch(self, client, test_db, viewer_headers):
        sw1 = _switch(test_db, "SW1", "10.0.0.1")

        resp = _post_scan(client, test_db, viewer_headers, json={"switch_ids": [sw1]})

        assert resp.status_code == 403, resp.text

    def test_scoped_scan_takes_the_global_lock(self, client, test_db, auth_headers):
        sw1 = _switch(test_db, "SW1", "10.0.0.1")
        test_db.add(
            ScanHistory(
                scan_id=111,
                started_at=datetime.now(timezone.utc),
                status="running",
                trigger="manual",
                switches_done=0,
            )
        )
        test_db.commit()

        resp = _post_scan(client, test_db, auth_headers, json={"switch_ids": [sw1]})

        assert resp.status_code == 409, resp.text
        assert resp.json()["detail"]["scan_id"] == 111

    @patch("netmapper.main.ScannerFactory")
    def test_scoped_scan_counts_against_cooldown(
        self, mock_factory, client, test_db, auth_headers
    ):
        _mock_scanner(mock_factory)
        sw1 = _switch(test_db, "SW1", "10.0.0.1")

        with patch("netmapper.scan_governance.scan_cooldown_seconds", return_value=60):
            first = _post_scan(
                client, test_db, auth_headers, json={"switch_ids": [sw1]}
            )
            second = _post_scan(client, test_db, auth_headers)

        assert first.status_code == 202, first.text
        assert second.status_code == 429, second.text
        assert "Retry-After" in second.headers


@pytest.mark.integration
class TestHourlyLimitCountsEachScanOnce:
    """One manual scan writes scan.trigger (request) and scan.complete
    (finish). Only scan.trigger counts, so a limit of N allows N scans."""

    @pytest.mark.parametrize("limit", [1, 3])
    @patch("netmapper.main.ScannerFactory")
    def test_limit_n_allows_n_scans(
        self, mock_factory, limit, client, test_db, auth_headers
    ):
        _mock_scanner(mock_factory)
        sw1 = _switch(test_db, "SW1", "10.0.0.1")

        with patch(
            "netmapper.scan_governance.scan_user_hourly_limit", return_value=limit
        ):
            for i in range(limit):
                body = {"switch_ids": [sw1]} if i % 2 else None
                resp = _post_scan(client, test_db, auth_headers, json=body)
                assert resp.status_code == 202, f"scan {i + 1}: {resp.text}"
                # The scan finished (TestClient runs the background task).
                assert _history(test_db, resp.json()["scan_id"]).status == "success"
            refused = _post_scan(client, test_db, auth_headers)

        assert refused.status_code == 429, refused.text
        assert f"({limit}/{limit} in the last hour)" in refused.json()["detail"]
        assert len(_trigger_audits(test_db)) == limit
        assert len(_trigger_audits(test_db, "scan.complete")) == limit


# ============================================
# Reading the scope back
# ============================================


@pytest.mark.integration
class TestScanScopeReadBack:
    @patch("netmapper.main.ScannerFactory")
    def test_get_scan_and_history_show_scope(
        self, mock_factory, client, test_db, auth_headers
    ):
        _mock_scanner(mock_factory)
        sw1 = _switch(test_db, "SW1", "10.0.0.1")
        _switch(test_db, "SW2", "10.0.0.2")

        resp = _post_scan(client, test_db, auth_headers, json={"switch_ids": [sw1]})
        scan_id = resp.json()["scan_id"]

        progress = client.get(f"/scans/{scan_id}", headers=auth_headers)
        assert progress.status_code == 200, progress.text
        assert progress.json()["switch_ids"] == [sw1]
        assert progress.json()["switches_total"] == 1

        history = client.get("/scan-history", headers=auth_headers)
        assert history.status_code == 200, history.text
        rows = [r for r in history.json() if r["scan_id"] == scan_id]
        assert rows and rows[0]["switch_ids"] == [sw1]

    def test_get_scan_full_scan_shows_null_scope(self, client, test_db, auth_headers):
        test_db.add(
            ScanHistory(
                scan_id=222,
                started_at=datetime.now(timezone.utc),
                status="pending",
                trigger="manual",
                switches_done=0,
            )
        )
        test_db.commit()

        resp = client.get("/scans/222", headers=auth_headers)

        assert resp.status_code == 200, resp.text
        assert resp.json()["switch_ids"] is None


# ============================================
# Scheduler path: _run_scan with switch_ids
# ============================================


@pytest.mark.integration
class TestRunScanScope:
    @patch("netmapper.main.ScannerFactory")
    def test_run_scan_stores_scope(self, mock_factory, test_db):
        from netmapper.main import _run_scan

        _mock_scanner(mock_factory)
        sw1 = _switch(test_db, "SW1", "10.0.0.1")
        _switch(test_db, "SW2", "10.0.0.2")

        result = _run_scan(
            test_db, actor=None, trigger="scheduled", switch_ids=[sw1, sw1]
        )

        row = _history(test_db, result.scan_id)
        assert row.switch_ids == [sw1]
        assert row.switch_count == 1
        audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "scheduled_scan.run")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert audit is not None
        assert audit.context["switch_ids"] == [sw1]

    def test_run_scan_without_scope_stores_null(self, test_db):
        from netmapper.main import _run_scan

        result = _run_scan(test_db, actor=None, trigger="scheduled")

        row = _history(test_db, result.scan_id)
        assert row.switch_ids is None


# ============================================
# Migration 0060
# ============================================

_MIGRATION = (
    Path(__file__).resolve().parent.parent
    / "netmapper"
    / "alembic"
    / "versions"
    / "20261225_010000_0060_scan_history_switch_ids.py"
)


def _load_migration():
    spec = importlib.util.spec_from_file_location("mig_0060", _MIGRATION)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestMigration0060:
    def test_revision_chain(self):
        mod = _load_migration()
        assert mod.revision == "0060_scan_history_switch_ids"
        assert mod.down_revision == "0059_ssh_host_keys"
        assert len(mod.revision) <= 32

    def test_upgrade_and_downgrade(self):
        mod = _load_migration()
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "CREATE TABLE scan_history (id INTEGER PRIMARY KEY, "
                    "scan_id BIGINT NOT NULL, status VARCHAR NOT NULL)"
                )
            )
            conn.execute(
                sa.text(
                    "INSERT INTO scan_history (scan_id, status) "
                    "VALUES (1, 'success')"
                )
            )
            with Operations.context(MigrationContext.configure(conn)):
                mod.upgrade()
            cols = {c["name"] for c in sa.inspect(conn).get_columns("scan_history")}
            assert "switch_ids" in cols
            assert (
                conn.execute(sa.text("SELECT switch_ids FROM scan_history")).scalar()
                is None
            )
            with Operations.context(MigrationContext.configure(conn)):
                mod.downgrade()
            cols = {c["name"] for c in sa.inspect(conn).get_columns("scan_history")}
            assert "switch_ids" not in cols
            assert (
                conn.execute(sa.text("SELECT count(*) FROM scan_history")).scalar() == 1
            )
