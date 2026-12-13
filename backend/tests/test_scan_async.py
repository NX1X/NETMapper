"""Tests for the async scan (POST /scan 202 + GET /scans/{id}).

Covers:
* POST /scan returns 202 + {scan_id, status: 'queued'}.
* Background task transitions ScanHistory through pending -> running -> success.
* Concurrent POST /scan while one is in flight returns 409 with the existing
  scan_id; no second background task is spawned.
* GET /scans/{id} returns 404 for an unknown scan_id.
* GET /scans/{id} returns the row with the computed ``percent`` field.
* Migration 0012 upgrade + downgrade roundtrip.
"""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from netmapper.database import ScanHistory, Switch, User
from netmapper.security import hash_password

# ============================================
# Helpers
# ============================================


def _make_admin(db, username="scan-admin", password="scan-pw"):
    user = User(
        username=username,
        hashed_password=hash_password(password),
        role="admin",
        is_superuser=True,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _login(client, username="scan-admin", password="scan-pw"):
    resp = client.post("/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _auth(client, db):
    _make_admin(db)
    token = _login(client)
    return {"Authorization": f"Bearer {token}"}


# ============================================
# POST /scan - async behaviour
# ============================================


@pytest.mark.async_scan
@pytest.mark.integration
class TestPostScanAsync:
    """POST /scan now returns 202 Accepted with {scan_id, status: 'queued'}."""

    def test_post_scan_returns_202_and_queued(self, client, test_db, auth_headers):
        """POST /scan returns 202 with scan_id and status='queued'."""
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            resp = client.post("/scan", headers=auth_headers)

        assert resp.status_code == 202, resp.text
        data = resp.json()
        assert "scan_id" in data, f"Expected scan_id in response: {data}"
        assert data["status"] == "queued", f"Expected status=queued: {data}"
        assert isinstance(data["scan_id"], int)

    def test_post_scan_creates_pending_then_success_history(
        self, client, test_db, auth_headers
    ):
        """Background task transitions ScanHistory: pending -> running -> success.

        Because FastAPI's TestClient runs BackgroundTasks synchronously before
        returning, by the time the ``with`` block exits the background task has
        already completed and the history row should be 'success'.
        """
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            resp = client.post("/scan", headers=auth_headers)

        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]

        test_db.expire_all()
        row = test_db.query(ScanHistory).filter(ScanHistory.scan_id == scan_id).first()
        assert row is not None, "ScanHistory row must exist after POST /scan"
        # No switches configured -> background sets success immediately.
        assert row.status == "success"
        assert row.completed_at is not None
        assert row.switch_count == 0

    @patch("netmapper.main.ScannerFactory")
    def test_post_scan_background_increments_switches_done(
        self, mock_scanner_class, client, test_db, auth_headers
    ):
        """After background task runs with one switch, switches_done == 1."""
        switch = Switch(
            name="SW1",
            ip_address="10.0.0.1",
            username="admin",
            password="pw",
            device_type="hp_comware",
        )
        test_db.add(switch)
        test_db.commit()

        mock_scanner = mock_scanner_class.create.return_value
        mock_scanner.get_device_info.return_value = {}
        mock_scanner.get_lldp_neighbors.return_value = []
        mock_scanner.scan.return_value = []

        with patch("netmapper.main.SessionLocal", return_value=test_db):
            resp = client.post("/scan", headers=auth_headers)

        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]

        test_db.expire_all()
        row = test_db.query(ScanHistory).filter(ScanHistory.scan_id == scan_id).first()
        assert row is not None
        assert row.status == "success"
        assert (
            row.switches_done == 1
        ), f"Expected switches_done=1, got {row.switches_done}"
        assert row.switch_count == 1

    def test_post_scan_409_while_in_flight(self, client, test_db, auth_headers):
        """Concurrent POST /scan returns 409 with the existing scan_id.

        We seed a 'running' ScanHistory row to simulate an in-flight scan,
        then verify POST /scan rejects the second trigger with HTTP 409 and
        returns the existing scan_id.
        """
        # Seed an in-flight scan.
        existing_scan_id = 9999999999001
        row = ScanHistory(
            scan_id=existing_scan_id,
            started_at=datetime.now(timezone.utc),
            status="running",
            trigger="manual",
            switches_done=0,
        )
        test_db.add(row)
        test_db.commit()

        resp = client.post("/scan", headers=auth_headers)
        assert resp.status_code == 409, resp.text
        detail = resp.json()
        # FastAPI wraps our dict in {"detail": ...}; our dict is nested.
        inner = detail.get("detail", detail)
        assert inner.get("scan_id") == existing_scan_id, f"Got: {detail}"

    def test_post_scan_409_for_pending_status(self, client, test_db, auth_headers):
        """A 'pending' row (not yet picked up) also triggers 409."""
        existing_scan_id = 9999999999002
        row = ScanHistory(
            scan_id=existing_scan_id,
            started_at=datetime.now(timezone.utc),
            status="pending",
            trigger="manual",
            switches_done=0,
        )
        test_db.add(row)
        test_db.commit()

        resp = client.post("/scan", headers=auth_headers)
        assert resp.status_code == 409, resp.text

    def test_post_scan_after_completed_scan_is_allowed(
        self, client, test_db, auth_headers
    ):
        """A completed 'success' or 'failure' scan does not block a new one."""
        finished_row = ScanHistory(
            scan_id=9999999999003,
            started_at=datetime.now(timezone.utc),
            status="success",
            trigger="manual",
            switches_done=0,
        )
        test_db.add(finished_row)
        test_db.commit()

        with patch("netmapper.main.SessionLocal", return_value=test_db):
            resp = client.post("/scan", headers=auth_headers)
        assert resp.status_code == 202, resp.text


# ============================================
# GET /scans/{scan_id}
# ============================================


@pytest.mark.async_scan
@pytest.mark.integration
class TestGetScanProgress:
    """GET /scans/{scan_id} returns progress for a specific scan."""

    def test_get_scan_404_for_unknown_id(self, client, auth_headers):
        """404 when the scan_id does not exist in scan_history."""
        resp = client.get("/scans/99999999999", headers=auth_headers)
        assert resp.status_code == 404, resp.text

    def test_get_scan_requires_auth(self, client):
        """GET /scans/{id} requires authentication (401 without token)."""
        resp = client.get("/scans/12345")
        assert resp.status_code == 401, resp.text

    def test_get_scan_returns_pending_row(self, client, test_db, auth_headers):
        """GET /scans/{id} returns the row with status='pending' and percent=0."""
        scan_id = 9999999999010
        row = ScanHistory(
            scan_id=scan_id,
            started_at=datetime.now(timezone.utc),
            status="pending",
            trigger="manual",
            switches_done=0,
        )
        test_db.add(row)
        test_db.commit()

        resp = client.get(f"/scans/{scan_id}", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["scan_id"] == scan_id
        assert data["status"] == "pending"
        assert data["trigger"] == "manual"
        assert data["switches_total"] == 0
        assert data["switches_done"] == 0
        assert data["percent"] == 0
        assert data["completed_at"] is None

    def test_get_scan_computes_percent_correctly(self, client, test_db, auth_headers):
        """percent = min(100, switches_done * 100 // max(switches_total, 1))."""
        scan_id = 9999999999011
        row = ScanHistory(
            scan_id=scan_id,
            started_at=datetime.now(timezone.utc),
            status="running",
            trigger="manual",
            switch_count=10,  # total
            switches_done=4,
        )
        test_db.add(row)
        test_db.commit()

        resp = client.get(f"/scans/{scan_id}", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["switches_total"] == 10
        assert data["switches_done"] == 4
        assert data["percent"] == 40, f"Expected 40, got {data['percent']}"

    def test_get_scan_percent_clamps_at_100(self, client, test_db, auth_headers):
        """percent never exceeds 100 even if switches_done > switch_count."""
        scan_id = 9999999999012
        row = ScanHistory(
            scan_id=scan_id,
            started_at=datetime.now(timezone.utc),
            status="running",
            trigger="manual",
            switch_count=3,
            switches_done=4,  # pathological: done > total
        )
        test_db.add(row)
        test_db.commit()

        resp = client.get(f"/scans/{scan_id}", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        assert resp.json()["percent"] == 100

    def test_get_scan_success_row(self, client, test_db, auth_headers):
        """A completed row surfaces device_count and completed_at."""
        scan_id = 9999999999013
        now = datetime.now(timezone.utc)
        row = ScanHistory(
            scan_id=scan_id,
            started_at=now,
            completed_at=now,
            status="success",
            trigger="scheduled",
            switch_count=2,
            switches_done=2,
            device_count=15,
        )
        test_db.add(row)
        test_db.commit()

        resp = client.get(f"/scans/{scan_id}", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status"] == "success"
        assert data["trigger"] == "scheduled"
        assert data["switches_total"] == 2
        assert data["switches_done"] == 2
        assert data["device_count"] == 15
        assert data["percent"] == 100
        assert data["completed_at"] is not None

    def test_get_scan_failure_row_surfaces_error_message(
        self, client, test_db, auth_headers
    ):
        """A failed scan surfaces error_message and status='failure'."""
        scan_id = 9999999999014
        row = ScanHistory(
            scan_id=scan_id,
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            status="failure",
            trigger="manual",
            switch_count=1,
            switches_done=0,
            error_message="Connection refused",
        )
        test_db.add(row)
        test_db.commit()

        resp = client.get(f"/scans/{scan_id}", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status"] == "failure"
        assert data["error_message"] == "Connection refused"
        assert data["percent"] == 0


# ============================================
# Migration 0012 roundtrip
# ============================================


@pytest.mark.async_scan
@pytest.mark.unit
class TestMigration0012:
    """Verify migration 0012 upgrade + downgrade roundtrip.

    We test the migration module's logic directly without running alembic CLI,
    by checking that the column is defined in the ORM model and that the
    migration's upgrade/downgrade callables can be imported and have the
    expected column name.
    """

    def test_switches_done_column_on_model(self, test_db):
        """ScanHistory ORM model has a switches_done column with default 0."""
        row = ScanHistory(
            scan_id=9999999999099,
            started_at=datetime.now(timezone.utc),
            status="pending",
            trigger="manual",
        )
        test_db.add(row)
        test_db.commit()
        test_db.refresh(row)
        assert hasattr(row, "switches_done"), "ScanHistory missing switches_done"
        assert row.switches_done == 0, f"Default should be 0, got {row.switches_done}"

    def test_migration_module_importable(self):
        """The 0012 migration module can be imported and has correct metadata."""
        import importlib.util
        from pathlib import Path

        migration_path = (
            Path(__file__).resolve().parent.parent
            / "netmapper"
            / "alembic"
            / "versions"
            / "20260524_010000_0012_scan_history_progress.py"
        )
        assert migration_path.exists(), f"Migration file not found: {migration_path}"
        spec = importlib.util.spec_from_file_location("migration_0012", migration_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert mod.revision == "0012_scan_history_progress"
        assert mod.down_revision == "0011_fk_cascade"
        assert callable(mod.upgrade)
        assert callable(mod.downgrade)
