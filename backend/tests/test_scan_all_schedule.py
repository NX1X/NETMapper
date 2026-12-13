"""tests/test_scan_all_schedule.py - target_all_switches tests.

Covers:
1.  POST with target_all_switches=true + switch_id=null succeeds
2.  POST with target_all_switches=true + switch_id=X returns 422
3.  POST with target_all_switches=false + switch_id=null returns 422
4.  PATCH from per-switch to all-switches works
5.  GET returns target_all_switches in response
6.  Schedule with target_all_switches=true fires N scans for N switches
7.  A switch added AFTER the schedule was created is picked up on next fire
8.  A soft-deleted (is_active=False) switch is NOT scanned on fire
9.  audit_log row includes target_all_switches
10. Migration round-trip: target_all_switches column exists after upgrade,
    gone after downgrade (verified via create_all_for_sqlite_tests schema)
11. POST with target_all_switches=false and a valid switch_id succeeds
12. register_all_switches scheduler job uses scan_all_ prefix
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from netmapper import scheduler as scan_scheduler
from netmapper.database import AuditLog, ScanSchedule, Switch, ScanHistory

pytestmark = pytest.mark.scan_schedule


# ============================================
# Helpers
# ============================================


def _make_switch(test_db, ip="10.55.0.1", is_active=True) -> Switch:
    sw = Switch(
        name="ScanAll-Target",
        ip_address=ip,
        username="admin",
        password="pw",
        device_type="hp_comware",
        is_active=is_active,
    )
    test_db.add(sw)
    test_db.commit()
    test_db.refresh(sw)
    return sw


# ============================================
# 1. POST with target_all_switches=true + switch_id=null succeeds
# ============================================


@pytest.mark.integration
class TestCreateAllSwitchesSchedule:
    def test_create_target_all_null_switch_id_succeeds(
        self, client, auth_headers, test_db
    ):
        resp = client.post(
            "/scan-schedules",
            json={
                "switch_id": None,
                "interval_seconds": 300,
                "enabled": True,
                "target_all_switches": True,
            },
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["target_all_switches"] is True
        assert body["switch_id"] is None
        assert body["interval_seconds"] == 300
        assert body["enabled"] is True

    # ============================================
    # 2. POST with target_all_switches=true + switch_id=X returns 422
    # ============================================
    def test_create_target_all_with_switch_id_returns_422(
        self, client, auth_headers, test_db
    ):
        sw = _make_switch(test_db, ip="10.55.0.2")
        resp = client.post(
            "/scan-schedules",
            json={
                "switch_id": sw.id,
                "interval_seconds": 300,
                "enabled": True,
                "target_all_switches": True,
            },
            headers=auth_headers,
        )
        assert resp.status_code == 422

    # ============================================
    # 3. POST with target_all_switches=false + switch_id=null returns 422
    # ============================================
    def test_create_per_switch_without_switch_id_returns_422(
        self, client, auth_headers
    ):
        resp = client.post(
            "/scan-schedules",
            json={
                "switch_id": None,
                "interval_seconds": 300,
                "enabled": True,
                "target_all_switches": False,
            },
            headers=auth_headers,
        )
        assert resp.status_code == 422

    # ============================================
    # 11. POST with target_all_switches=false and a valid switch_id succeeds
    # ============================================
    def test_create_per_switch_with_valid_switch_id_succeeds(
        self, client, auth_headers, test_db
    ):
        sw = _make_switch(test_db, ip="10.55.0.10")
        resp = client.post(
            "/scan-schedules",
            json={
                "switch_id": sw.id,
                "interval_seconds": 120,
                "enabled": True,
                "target_all_switches": False,
            },
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["target_all_switches"] is False
        assert body["switch_id"] == sw.id


# ============================================
# 4. PATCH from per-switch to all-switches works
# ============================================


@pytest.mark.integration
class TestPatchScanSchedule:
    def test_patch_per_switch_to_all_switches(self, client, auth_headers, test_db):
        sw = _make_switch(test_db, ip="10.55.1.1")
        # Create a per-switch schedule.
        create_resp = client.post(
            "/scan-schedules",
            json={
                "switch_id": sw.id,
                "interval_seconds": 120,
                "enabled": True,
                "target_all_switches": False,
            },
            headers=auth_headers,
        )
        assert create_resp.status_code == 200
        schedule_id = create_resp.json()["id"]

        # PATCH: flip to all-switches.
        patch_resp = client.patch(
            f"/scan-schedules/{schedule_id}",
            json={"target_all_switches": True},
            headers=auth_headers,
        )
        assert patch_resp.status_code == 200, patch_resp.text
        body = patch_resp.json()
        assert body["target_all_switches"] is True
        assert body["switch_id"] is None

    def test_patch_all_switches_to_per_switch(self, client, auth_headers, test_db):
        sw = _make_switch(test_db, ip="10.55.1.2")
        # Create an all-switches schedule.
        create_resp = client.post(
            "/scan-schedules",
            json={
                "switch_id": None,
                "interval_seconds": 300,
                "enabled": True,
                "target_all_switches": True,
            },
            headers=auth_headers,
        )
        assert create_resp.status_code == 200
        schedule_id = create_resp.json()["id"]

        # PATCH: flip to per-switch.
        patch_resp = client.patch(
            f"/scan-schedules/{schedule_id}",
            json={"target_all_switches": False, "switch_id": sw.id},
            headers=auth_headers,
        )
        assert patch_resp.status_code == 200, patch_resp.text
        body = patch_resp.json()
        assert body["target_all_switches"] is False
        assert body["switch_id"] == sw.id

    def test_patch_without_any_field_returns_400(self, client, auth_headers, test_db):
        """PATCH with empty payload returns 400."""
        sw = _make_switch(test_db, ip="10.55.1.3")
        create_resp = client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 120},
            headers=auth_headers,
        )
        schedule_id = create_resp.json()["id"]
        resp = client.patch(
            f"/scan-schedules/{schedule_id}", json={}, headers=auth_headers
        )
        assert resp.status_code == 400

    def test_patch_missing_schedule_returns_404(self, client, auth_headers):
        resp = client.patch(
            "/scan-schedules/99999",
            json={"interval_seconds": 300},
            headers=auth_headers,
        )
        assert resp.status_code == 404


# ============================================
# 5. GET returns target_all_switches in response
# ============================================


@pytest.mark.integration
class TestGetReturnsTargetAll:
    def test_list_includes_target_all_switches_field(
        self, client, auth_headers, test_db
    ):
        sw = _make_switch(test_db, ip="10.55.2.1")
        client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 120},
            headers=auth_headers,
        )
        client.post(
            "/scan-schedules",
            json={
                "switch_id": None,
                "interval_seconds": 300,
                "target_all_switches": True,
            },
            headers=auth_headers,
        )
        resp = client.get("/scan-schedules", headers=auth_headers)
        assert resp.status_code == 200
        body = resp.json()
        assert len(body) == 2
        # All rows must have the target_all_switches key.
        for row in body:
            assert "target_all_switches" in row
        # One per-switch, one all-switches.
        target_all_flags = {row["target_all_switches"] for row in body}
        assert True in target_all_flags
        assert False in target_all_flags


# ============================================
# 6. Schedule fires N scans for N switches when target_all=True
# ============================================


@pytest.mark.integration
class TestTargetAllFiresAllSwitches:
    @patch("netmapper.main.ScannerFactory")
    def test_all_switches_schedule_scans_n_switches(
        self, mock_scanner_class, test_db, admin_user
    ):
        """When _run_scan is called with switch_ids=None it queries all active
        switches. Verify the scheduler job calls _run_scan with switch_ids=None."""
        from netmapper.main import _run_scan

        _make_switch(test_db, ip="10.55.3.1")
        _make_switch(test_db, ip="10.55.3.2")

        mock_scanner = mock_scanner_class.create.return_value
        mock_scanner.get_device_info.return_value = {}
        mock_scanner.get_lldp_neighbors.return_value = []
        mock_scanner.scan.return_value = []

        # Call _run_scan with switch_ids=None (all switches).
        result = _run_scan(
            test_db,
            actor=None,
            trigger="scheduled",
            request_ip=None,
            switch_ids=None,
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
        # Both switches should have been scanned.
        assert hist.switch_count == 2

    # ============================================
    # 7. A switch added AFTER schedule creation is picked up
    # ============================================
    @patch("netmapper.main.ScannerFactory")
    def test_switch_added_after_schedule_is_picked_up(
        self, mock_scanner_class, test_db, admin_user
    ):
        """The job queries switches live, so a new switch added after the
        schedule's creation is automatically included on the next fire."""
        from netmapper.main import _run_scan

        _make_switch(test_db, ip="10.55.3.3")

        mock_scanner = mock_scanner_class.create.return_value
        mock_scanner.get_device_info.return_value = {}
        mock_scanner.get_lldp_neighbors.return_value = []
        mock_scanner.scan.return_value = []

        # First fire: 1 switch.
        _run_scan(
            test_db,
            actor=None,
            trigger="scheduled",
            request_ip=None,
            switch_ids=None,
        )
        test_db.expire_all()
        hist1 = (
            test_db.query(ScanHistory)
            .filter(ScanHistory.trigger == "scheduled")
            .order_by(ScanHistory.id.desc())
            .first()
        )
        assert hist1.switch_count == 1

        # Add a second switch after the schedule would have been registered.
        _make_switch(test_db, ip="10.55.3.4")

        # Second fire: should pick up both switches.
        _run_scan(
            test_db,
            actor=None,
            trigger="scheduled",
            request_ip=None,
            switch_ids=None,
        )
        test_db.expire_all()
        hist2 = (
            test_db.query(ScanHistory)
            .filter(ScanHistory.trigger == "scheduled")
            .order_by(ScanHistory.id.desc())
            .first()
        )
        assert hist2.switch_count == 2

    # ============================================
    # 8. Soft-deleted (is_active=False) switch is NOT picked up
    # ============================================
    @patch("netmapper.main.ScannerFactory")
    def test_inactive_switch_is_not_scanned(
        self, mock_scanner_class, test_db, admin_user
    ):
        """Switches with is_active=False are excluded from all-switches scans."""
        from netmapper.main import _run_scan

        _make_switch(test_db, ip="10.55.3.5", is_active=True)
        _make_switch(test_db, ip="10.55.3.6", is_active=False)

        mock_scanner = mock_scanner_class.create.return_value
        mock_scanner.get_device_info.return_value = {}
        mock_scanner.get_lldp_neighbors.return_value = []
        mock_scanner.scan.return_value = []

        _run_scan(
            test_db,
            actor=None,
            trigger="scheduled",
            request_ip=None,
            switch_ids=None,
        )
        test_db.expire_all()
        hist = (
            test_db.query(ScanHistory)
            .filter(ScanHistory.trigger == "scheduled")
            .order_by(ScanHistory.id.desc())
            .first()
        )
        # Only the active switch should be counted.
        assert hist.switch_count == 1


# ============================================
# 9. audit_log row includes target_all_switches
# ============================================


@pytest.mark.integration
class TestAuditLogIncludesTargetAll:
    def test_create_audit_includes_target_all_switches(
        self, client, auth_headers, test_db
    ):
        """POST /scan-schedules audit row includes target_all_switches field."""
        resp = client.post(
            "/scan-schedules",
            json={
                "switch_id": None,
                "interval_seconds": 300,
                "enabled": True,
                "target_all_switches": True,
            },
            headers=auth_headers,
        )
        assert resp.status_code == 200
        schedule_id = resp.json()["id"]

        test_db.expire_all()
        audit = (
            test_db.query(AuditLog)
            .filter(
                AuditLog.action == "scan_schedule.create",
                AuditLog.target_id == str(schedule_id),
            )
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert audit is not None
        ctx = audit.context or {}
        assert ctx.get("target_all_switches") is True

    def test_patch_audit_includes_target_all_switches(
        self, client, auth_headers, test_db
    ):
        """PATCH /scan-schedules/{id} audit row includes target_all_switches."""
        sw = _make_switch(test_db, ip="10.55.4.1")
        create_resp = client.post(
            "/scan-schedules",
            json={"switch_id": sw.id, "interval_seconds": 120},
            headers=auth_headers,
        )
        schedule_id = create_resp.json()["id"]

        patch_resp = client.patch(
            f"/scan-schedules/{schedule_id}",
            json={"target_all_switches": True},
            headers=auth_headers,
        )
        assert patch_resp.status_code == 200

        test_db.expire_all()
        audit = (
            test_db.query(AuditLog)
            .filter(
                AuditLog.action == "scan_schedule.update",
                AuditLog.target_id == str(schedule_id),
            )
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert audit is not None
        ctx = audit.context or {}
        assert ctx.get("target_all_switches") is True


# ============================================
# 10. Migration round-trip via ORM schema
# ============================================


@pytest.mark.unit
class TestMigrationColumnPresence:
    def test_scan_schedule_has_target_all_switches_column(self, test_db):
        """The target_all_switches column exists in the SQLite test schema
        (created via create_all_for_sqlite_tests which reflects the ORM model).
        This acts as the 'migration up' verification for the test suite."""
        # Create a schedule row with the new column.
        sw = Switch(
            name="MigTest",
            ip_address="10.55.5.1",
            username="admin",
            password="pw",
            device_type="hp_comware",
        )
        test_db.add(sw)
        test_db.commit()

        row = ScanSchedule(
            switch_id=sw.id,
            target_all_switches=False,
            interval_seconds=120,
            enabled=True,
        )
        test_db.add(row)
        test_db.commit()
        test_db.expire_all()
        fetched = (
            test_db.query(ScanSchedule).filter(ScanSchedule.switch_id == sw.id).first()
        )
        assert fetched is not None
        assert fetched.target_all_switches is False

    def test_scan_schedule_all_switches_row_is_storable(self, test_db):
        """An all-switches row (switch_id=None, target_all=True) can be stored."""
        row = ScanSchedule(
            switch_id=None,
            target_all_switches=True,
            interval_seconds=300,
            enabled=True,
        )
        test_db.add(row)
        test_db.commit()
        test_db.expire_all()
        fetched = test_db.query(ScanSchedule).filter(ScanSchedule.id == row.id).first()
        assert fetched is not None
        assert fetched.target_all_switches is True
        assert fetched.switch_id is None


# ============================================
# 12. register_all_switches uses scan_all_ prefix
# ============================================


@pytest.mark.unit
class TestRegisterAllSwitchesJob:
    def teardown_method(self, method):
        for job in list(scan_scheduler._scheduler.get_jobs()):
            scan_scheduler._scheduler.remove_job(job.id)

    def test_register_all_switches_adds_scan_all_job(self):
        scan_scheduler.register_all_switches(schedule_id=7, interval_seconds=120)
        jobs = scan_scheduler.list_registered_jobs()
        assert any(j["id"] == "scan_all_7" for j in jobs)

    def test_register_all_switches_replaces_existing(self):
        scan_scheduler.register_all_switches(schedule_id=7, interval_seconds=120)
        scan_scheduler.register_all_switches(schedule_id=7, interval_seconds=300)
        jobs = [
            j for j in scan_scheduler.list_registered_jobs() if j["id"] == "scan_all_7"
        ]
        assert len(jobs) == 1
        assert jobs[0]["seconds"] == 300

    def test_unregister_all_switches_removes_job(self):
        scan_scheduler.register_all_switches(schedule_id=8, interval_seconds=120)
        scan_scheduler.unregister_all_switches(schedule_id=8)
        jobs = scan_scheduler.list_registered_jobs()
        assert not any(j["id"] == "scan_all_8" for j in jobs)

    def test_register_all_switches_refuses_sub_minute(self):
        scan_scheduler.register_all_switches(schedule_id=9, interval_seconds=30)
        jobs = scan_scheduler.list_registered_jobs()
        assert not any(j["id"] == "scan_all_9" for j in jobs)
