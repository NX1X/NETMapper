"""Tests for the scheduled-scanning subsystem.

Covers:

* ``NETMAPPER_SCHEDULER_ENABLED`` decides whether scan schedules fire. It is
  on by default; conftest sets it to false for the suite. The scheduler
  itself does NOT start while ``NETMAPPER_TESTING`` is set.
* ``scheduler.register_switch`` / ``unregister_switch`` mutate the scheduler
  job list as expected (we do NOT actually ``start()`` the scheduler so no
  background thread runs).
* The shared scan worker ``main._run_scan`` writes a
  ``ScanHistory(trigger='scheduled')`` row plus an AuditLog row whose
  ``action == 'scheduled_scan.run'`` and ``actor_username`` is None when
  called the way the scheduler calls it. We do NOT exercise APScheduler's
  clock - the brief's preferred approach (deterministic, no freezegun).
* The /scan-schedules CRUD endpoints work, are admin-gated, and reject
  sub-minute intervals.
* The /scan-history GET endpoint filters and orders newest-first.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from netmapper import scheduler as scan_scheduler
from netmapper.database import AuditLog, ScanHistory, ScanSchedule, Switch

# ============================================
# Env gates: scan schedules vs the scheduler itself
# ============================================


@pytest.mark.unit
class TestSchedulerStartGate:
    def test_is_enabled_default_true(self, monkeypatch):
        """Scheduled scans are on by default. conftest sets the variable to
        false for the suite, so delete it to see the registry default."""
        monkeypatch.delenv(scan_scheduler.ENV_SCHEDULER_ENABLED, raising=False)
        assert scan_scheduler.is_enabled() is True

    def test_suite_runs_with_scheduled_scans_off(self):
        """conftest keeps scheduled scans off for the whole run."""
        assert scan_scheduler.is_enabled() is False

    def test_is_enabled_false_when_env_is_false(self, monkeypatch):
        monkeypatch.setenv(scan_scheduler.ENV_SCHEDULER_ENABLED, "false")
        assert scan_scheduler.is_enabled() is False

    @pytest.mark.parametrize("val", ["true", "TRUE", "1", "yes"])
    def test_is_enabled_true_when_env_truthy(self, monkeypatch, val):
        monkeypatch.setenv(scan_scheduler.ENV_SCHEDULER_ENABLED, val)
        assert scan_scheduler.is_enabled() is True

    def test_start_is_noop_under_testing_flag(self, monkeypatch):
        """``start()`` MUST NOT start the BackgroundScheduler while
        ``NETMAPPER_TESTING`` is set. This is the binding rule that keeps the
        pytest suite from launching a real background ticker; conftest sets
        the flag for the whole run."""
        monkeypatch.setenv(scan_scheduler.ENV_TESTING, "1")
        scan_scheduler.start()
        assert scan_scheduler._scheduler.running is False

    def test_start_does_not_depend_on_the_scan_flag(self, monkeypatch):
        """Turning scheduled scans off must NOT stop the scheduler.

        The same APScheduler carries the telemetry ping, audit and tool-run
        pruning, anomaly scoring and the weekly vendor refresh. Gating it on
        the scan flag silently disabled all of them. The scheduler is started
        through ``_start_scheduler_as_leader``, patched here so no real
        background thread is created.
        """
        monkeypatch.setenv(scan_scheduler.ENV_SCHEDULER_ENABLED, "false")
        monkeypatch.delenv(scan_scheduler.ENV_TESTING, raising=False)
        started = []
        monkeypatch.setattr(
            scan_scheduler, "_start_scheduler_as_leader", lambda: started.append(1)
        )
        scan_scheduler.start()
        assert started == [1]
        assert scan_scheduler.is_enabled() is False


# ============================================
# register/unregister mutate job list
# ============================================


@pytest.mark.unit
class TestRegisterUnregister:
    """``register_switch`` adds a job; ``unregister_switch`` removes it.

    These tests touch the SAME module-level scheduler singleton, so they
    clean up after themselves to avoid leaking jobs into other tests.
    """

    def teardown_method(self, method):
        # Remove any job left behind by this test class.
        for job in list(scan_scheduler._scheduler.get_jobs()):
            scan_scheduler._scheduler.remove_job(job.id)

    def test_register_adds_a_job(self):
        scan_scheduler.register_switch(42, 120)
        jobs = scan_scheduler.list_registered_jobs()
        assert any(j["id"] == "scan_switch_42" for j in jobs)

    def test_register_replaces_existing(self):
        scan_scheduler.register_switch(42, 120)
        scan_scheduler.register_switch(42, 300)
        # Still only one job for switch 42, with the updated interval.
        jobs = [
            j
            for j in scan_scheduler.list_registered_jobs()
            if j["id"] == "scan_switch_42"
        ]
        assert len(jobs) == 1
        assert jobs[0]["seconds"] == 300

    def test_unregister_removes_the_job(self):
        scan_scheduler.register_switch(42, 120)
        scan_scheduler.unregister_switch(42)
        jobs = scan_scheduler.list_registered_jobs()
        assert not any(j["id"] == "scan_switch_42" for j in jobs)

    def test_unregister_is_idempotent(self):
        scan_scheduler.unregister_switch(99)  # never registered
        # No exception.

    def test_register_refuses_sub_minute(self):
        scan_scheduler.register_switch(43, 10)
        jobs = scan_scheduler.list_registered_jobs()
        assert not any(j["id"] == "scan_switch_43" for j in jobs)


# ============================================
# The shared scan worker writes ScanHistory + AuditLog for scheduled runs
# ============================================


@pytest.mark.integration
class TestScheduledScanWritesHistoryAndAudit:
    @patch("netmapper.main.ScannerFactory")
    def test_scheduled_run_writes_history_and_audit(self, mock_scanner_class, test_db):
        """Call ``_run_scan(..., trigger='scheduled', actor=None)`` directly
        (the brief's preferred deterministic approach - we do NOT exercise
        APScheduler's clock or sleep). Assert that:

        * A ScanHistory row was created with trigger='scheduled'.
        * An AuditLog row was created with action='scheduled_scan.run' and
          NULL actor_username (the scheduler is not a user).
        """
        from netmapper.main import _run_scan

        switch = Switch(
            name="S-sched",
            ip_address="10.0.5.1",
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

        result = _run_scan(
            test_db,
            actor=None,
            trigger="scheduled",
            request_ip=None,
            switch_ids=[switch.id],
        )
        assert result.success is True

        test_db.expire_all()

        hist = (
            test_db.query(ScanHistory)
            .filter(ScanHistory.trigger == "scheduled")
            .order_by(ScanHistory.id.desc())
            .first()
        )
        assert hist is not None
        assert hist.status == "success"
        assert hist.trigger == "scheduled"
        assert hist.completed_at is not None
        assert hist.switch_count == 1

        audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "scheduled_scan.run")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert audit is not None
        assert audit.actor_username is None
        assert audit.actor_id is None
        ctx = audit.context or {}
        assert ctx.get("trigger") == "scheduled"
        assert ctx.get("switch_count") == 1

    @patch("netmapper.main.ScannerFactory")
    def test_manual_run_writes_history_and_audit(
        self, mock_scanner_class, test_db, admin_user
    ):
        """The manual path writes ScanHistory(trigger='manual') and
        AuditLog(action='scan.complete'). Mirror test for symmetry.
        (``scan.trigger`` is written only by POST /scan, at request time.)"""
        from netmapper.main import _run_scan

        switch = Switch(
            name="S-manual",
            ip_address="10.0.5.2",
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

        _run_scan(
            test_db,
            actor=admin_user,
            trigger="manual",
            request_ip="127.0.0.1",
            switch_ids=[switch.id],
        )

        test_db.expire_all()
        hist = (
            test_db.query(ScanHistory)
            .filter(ScanHistory.trigger == "manual")
            .order_by(ScanHistory.id.desc())
            .first()
        )
        assert hist is not None
        assert hist.status == "success"

        audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "scan.complete")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert audit is not None
        assert audit.actor_username == "test-admin"


# ============================================
# /scan-schedules CRUD endpoints
# ============================================


def _make_switch(test_db, ip="10.10.0.1") -> Switch:
    sw = Switch(
        name="Sched-target",
        ip_address=ip,
        username="admin",
        password="pw",
        device_type="hp_comware",
    )
    test_db.add(sw)
    test_db.commit()
    test_db.refresh(sw)
    return sw


@pytest.mark.integration
class TestScanSchedulesEndpoints:
    def test_list_empty(self, client, auth_headers):
        """GET /scan-schedules requires schedules:read (permission gate)."""
        resp = client.get("/scan-schedules", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json() == []

    def test_create_requires_admin(self, client, viewer_headers, test_db):
        sw = _make_switch(test_db)
        resp = client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 120, "enabled": True},
            headers=viewer_headers,
        )
        assert resp.status_code == 403

    def test_create_unauthenticated_returns_401(self, client, test_db):
        sw = _make_switch(test_db)
        resp = client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 120, "enabled": True},
        )
        assert resp.status_code == 401

    def test_create_happy_path(self, client, auth_headers, test_db):
        sw = _make_switch(test_db)
        resp = client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 120, "enabled": True},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["switch_id"] == sw.id
        assert body["interval_seconds"] == 120
        assert body["enabled"] is True

    def test_create_rejects_sub_minute(self, client, auth_headers, test_db):
        sw = _make_switch(test_db)
        resp = client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 5, "enabled": True},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_create_unknown_switch_404(self, client, auth_headers):
        resp = client.post(
            "/scan-schedules",
            json={"switch_id": 9999, "interval_seconds": 120, "enabled": True},
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_create_upserts_on_existing_switch(self, client, auth_headers, test_db):
        """Posting twice for the same switch updates the existing row."""
        sw = _make_switch(test_db)
        client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 120, "enabled": True},
            headers=auth_headers,
        )
        client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 300, "enabled": False},
            headers=auth_headers,
        )
        test_db.expire_all()
        rows = test_db.query(ScanSchedule).filter(ScanSchedule.switch_id == sw.id).all()
        assert len(rows) == 1
        assert rows[0].interval_seconds == 300
        assert rows[0].enabled is False

    def test_update(self, client, auth_headers, test_db):
        sw = _make_switch(test_db)
        client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 120, "enabled": True},
            headers=auth_headers,
        )
        resp = client.put(
            f"/scan-schedules/{sw.id}",
            json={"interval_seconds": 600},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["interval_seconds"] == 600

    def test_update_requires_at_least_one_field(self, client, auth_headers, test_db):
        sw = _make_switch(test_db)
        client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 120, "enabled": True},
            headers=auth_headers,
        )
        resp = client.put(f"/scan-schedules/{sw.id}", json={}, headers=auth_headers)
        assert resp.status_code == 400

    def test_update_404_for_missing(self, client, auth_headers):
        resp = client.put(
            "/scan-schedules/9999",
            json={"interval_seconds": 600},
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_delete(self, client, auth_headers, test_db):
        sw = _make_switch(test_db)
        client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 120, "enabled": True},
            headers=auth_headers,
        )
        resp = client.delete(f"/scan-schedules/{sw.id}", headers=auth_headers)
        assert resp.status_code == 200
        test_db.expire_all()
        assert (
            test_db.query(ScanSchedule).filter(ScanSchedule.switch_id == sw.id).count()
            == 0
        )

    def test_delete_404_for_missing(self, client, auth_headers):
        resp = client.delete("/scan-schedules/9999", headers=auth_headers)
        assert resp.status_code == 404


# ============================================
# /scan-history GET endpoint
# ============================================


@pytest.mark.integration
class TestScanHistoryEndpoint:
    @pytest.fixture(autouse=True)
    def _authenticated(self, client, auth_headers):
        # GET /scan-history needs devices:read; send admin auth on every call.
        client.headers.update(auth_headers)

    def test_requires_auth(self, client):
        resp = client.get("/scan-history", headers={"Authorization": ""})
        assert resp.status_code == 401

    def test_returns_newest_first_and_filters(self, client, test_db):
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        rows = [
            ScanHistory(
                scan_id=1,
                started_at=now - timedelta(minutes=3),
                completed_at=now - timedelta(minutes=2, seconds=50),
                status="success",
                trigger="manual",
                switch_count=2,
                device_count=10,
            ),
            ScanHistory(
                scan_id=2,
                started_at=now - timedelta(minutes=2),
                completed_at=now - timedelta(minutes=1, seconds=50),
                status="failure",
                trigger="scheduled",
                switch_count=1,
                device_count=0,
                error_message="boom",
            ),
            ScanHistory(
                scan_id=3,
                started_at=now - timedelta(minutes=1),
                completed_at=now,
                status="success",
                trigger="scheduled",
                switch_count=1,
                device_count=5,
            ),
        ]
        for r in rows:
            test_db.add(r)
        test_db.commit()

        # No filters: newest first.
        body = client.get("/scan-history").json()
        scan_ids = [r["scan_id"] for r in body]
        assert scan_ids[0] == 3
        assert scan_ids[-1] == 1

        # Filter by trigger=scheduled
        body = client.get("/scan-history?trigger=scheduled").json()
        assert all(r["trigger"] == "scheduled" for r in body)

        # Filter by status=failure
        body = client.get("/scan-history?status=failure").json()
        assert all(r["status"] == "failure" for r in body)

        # since/until
        body = client.get(
            f"/scan-history?since={(now - timedelta(minutes=1, seconds=30)).isoformat()}"
        ).json()
        # Only rows whose started_at >= 1m30s-ago - that's just scan 3.
        assert [r["scan_id"] for r in body] == [3]

    def test_limit_capped(self, client):
        resp = client.get("/scan-history?limit=2000")
        assert resp.status_code == 422


# ============================================
# reload_from_db re-syncs the scheduler against the DB
# ============================================


@pytest.mark.integration
class TestReloadFromDb:
    """``reload_from_db`` reads ``scan_schedules`` and (re)registers jobs.

    We pass a custom ``db_factory`` so the function uses the test session's
    engine, not the module-level production engine.
    """

    def teardown_method(self, method):
        for job in list(scan_scheduler._scheduler.get_jobs()):
            scan_scheduler._scheduler.remove_job(job.id)

    def test_reload_registers_enabled_rows(self, test_db):
        sw = _make_switch(test_db, ip="10.20.0.1")
        test_db.add(ScanSchedule(switch_id=sw.id, interval_seconds=120, enabled=True))
        test_db.commit()

        def factory():
            return test_db

        count = scan_scheduler.reload_from_db(db_factory=factory)
        assert count == 1
        assert any(
            j["id"] == f"scan_switch_{sw.id}"
            for j in scan_scheduler.list_registered_jobs()
        )

    def test_reload_skips_disabled_rows(self, test_db):
        sw = _make_switch(test_db, ip="10.20.0.2")
        test_db.add(ScanSchedule(switch_id=sw.id, interval_seconds=120, enabled=False))
        test_db.commit()

        def factory():
            return test_db

        count = scan_scheduler.reload_from_db(db_factory=factory)
        assert count == 0
        assert not any(
            j["id"] == f"scan_switch_{sw.id}"
            for j in scan_scheduler.list_registered_jobs()
        )

    def test_reload_removes_orphan_jobs(self, test_db):
        """A job for a switch no longer in the table (or now disabled) is
        unregistered on reload."""
        sw = _make_switch(test_db, ip="10.20.0.3")
        # Manually register a job whose backing row never existed in DB.
        scan_scheduler.register_switch(sw.id, 120)
        # Empty DB -> reload removes the orphan.

        def factory():
            return test_db

        scan_scheduler.reload_from_db(db_factory=factory)
        assert not any(
            j["id"] == f"scan_switch_{sw.id}"
            for j in scan_scheduler.list_registered_jobs()
        )


# ============================================
# db_factory: factory uses caller's session in teardown safely.
# ============================================


# ============================================
# The APScheduler job targets
# _run_scheduled_scan_for_switch / _for_all - kill switch + error paths
# ============================================


@pytest.mark.integration
class TestScheduledScanJobTargets:
    def test_switch_target_skips_when_autoscan_disabled(self, monkeypatch):
        """The per-switch job target short-circuits when the kill switch is off."""
        from netmapper import scheduler as sch

        monkeypatch.setenv("NETMAPPER_AUTO_SCAN_ENABLED", "false")
        with patch("netmapper.main._run_scan") as mock_run:
            sch._run_scheduled_scan_for_switch(switch_id=42)
        mock_run.assert_not_called()

    def test_all_target_skips_when_autoscan_disabled(self, monkeypatch):
        """The all-switches job target short-circuits when the kill switch is off."""
        from netmapper import scheduler as sch

        monkeypatch.setenv("NETMAPPER_AUTO_SCAN_ENABLED", "false")
        with patch("netmapper.main._run_scan") as mock_run:
            sch._run_scheduled_scan_for_all(schedule_id=1)
        mock_run.assert_not_called()

    def test_switch_target_calls_run_scan_when_enabled(self, monkeypatch):
        """With the kill switch on (default), the per-switch target calls _run_scan."""
        from netmapper import scheduler as sch

        monkeypatch.setenv("NETMAPPER_AUTO_SCAN_ENABLED", "true")
        with patch("netmapper.main._run_scan") as mock_run, patch.object(
            sch, "SessionLocal"
        ) as mock_sl:
            sch._run_scheduled_scan_for_switch(switch_id=7)
        mock_run.assert_called_once()
        # trigger='scheduled', actor=None, switch_ids=[7]
        _, kwargs = mock_run.call_args
        assert kwargs.get("trigger") == "scheduled"
        assert kwargs.get("actor") is None
        assert kwargs.get("switch_ids") == [7]
        # session was closed in finally
        mock_sl.return_value.close.assert_called_once()

    def test_switch_target_rolls_back_and_closes_on_error(self, monkeypatch):
        """A _run_scan exception is logged, rolled back, and the session closed."""
        from netmapper import scheduler as sch

        monkeypatch.setenv("NETMAPPER_AUTO_SCAN_ENABLED", "true")
        with patch(
            "netmapper.main._run_scan", side_effect=RuntimeError("boom")
        ), patch.object(sch, "SessionLocal") as mock_sl:
            # Should not raise - the job target swallows and logs.
            sch._run_scheduled_scan_for_switch(switch_id=9)
        mock_sl.return_value.rollback.assert_called_once()
        mock_sl.return_value.close.assert_called_once()

    def test_all_target_calls_run_scan_with_no_switch_filter(self, monkeypatch):
        """The all-switches target calls _run_scan without a switch_ids filter."""
        from netmapper import scheduler as sch

        monkeypatch.setenv("NETMAPPER_AUTO_SCAN_ENABLED", "true")
        with patch("netmapper.main._run_scan") as mock_run, patch.object(
            sch, "SessionLocal"
        ):
            sch._run_scheduled_scan_for_all(schedule_id=3)
        mock_run.assert_called_once()
        _, kwargs = mock_run.call_args
        assert kwargs.get("trigger") == "scheduled"
        # all-switches path passes switch_ids=None (or omits it)
        assert kwargs.get("switch_ids") in (None, [])
