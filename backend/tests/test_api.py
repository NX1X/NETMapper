"""
Integration tests for FastAPI endpoints

Tests all API endpoints including:
- Health check
- Switch management (CRUD)
- Device listing and retrieval
- Network scanning
- Error handling
"""

import pytest
from datetime import datetime, timezone
from unittest.mock import patch, ANY

from netmapper.database import Switch, Device

# ============================================
# Health Check Tests
# ============================================


@pytest.mark.integration
class TestHealthEndpoint:
    """Test health check endpoint.

    Health is split into liveness vs readiness: /health is pure liveness and
    no longer reports application metadata; /ready is the DB-touching
    readiness probe that Compose's healthcheck must hit. The detailed
    contracts live in tests/test_health.py.
    """

    def test_health_check(self, client):
        """/health returns 200 with at least ``{"status": "ok"}`` (liveness, no DB touch).

        The response may carry the optional ``scheduler_leader`` field; we check
        for key presence rather than exact equality so the test does not
        break when new fields are added.
        """
        response = client.get("/health")

        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"


# ============================================
# Root Endpoint Tests
# ============================================


@pytest.mark.integration
class TestRootEndpoint:
    """Test root HTML endpoint"""

    def test_root_returns_html(self, client):
        """Test that root endpoint returns HTML page"""
        response = client.get("/")

        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]
        assert b"NETMapper" in response.content
        assert b"Scan Network" in response.content
        assert b'"Source Sans 3", system-ui' in response.content


# ============================================
# Switch Management Tests
# ============================================


@pytest.mark.integration
class TestSwitchEndpoints:
    """Test switch management endpoints"""

    def test_add_switch_success(self, client, sample_switch_data, auth_headers):
        """Test adding a new switch"""
        response = client.post(
            "/switches", json=sample_switch_data, headers=auth_headers
        )

        assert response.status_code == 200
        data = response.json()
        assert data["name"] == sample_switch_data["name"]
        assert data["ip_address"] == sample_switch_data["ip_address"]
        assert data["is_active"] is True
        assert "id" in data

    def test_add_switch_duplicate_ip(
        self, client, sample_switch_data, test_db, auth_headers
    ):
        """Test adding switch with duplicate IP address"""
        # Add first switch directly to database
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()

        # Try to add duplicate
        response = client.post(
            "/switches", json=sample_switch_data, headers=auth_headers
        )

        assert response.status_code == 400
        assert "already exists" in response.json()["detail"]

    def test_add_switch_invalid_data(self, client, auth_headers):
        """Test adding switch with invalid data"""
        invalid_data = {
            "name": "Test Switch",
            # Missing required fields
        }

        response = client.post("/switches", json=invalid_data, headers=auth_headers)

        assert response.status_code == 422  # Validation error

    def test_add_switch_requires_auth(self, client, sample_switch_data):
        """POST /switches returns 401 without a token (RBAC)"""
        response = client.post("/switches", json=sample_switch_data)
        assert response.status_code == 401

    def test_add_switch_forbidden_for_non_admin(
        self, client, sample_switch_data, viewer_headers
    ):
        """POST /switches returns 403 for a non-admin user (RBAC)"""
        response = client.post(
            "/switches", json=sample_switch_data, headers=viewer_headers
        )
        assert response.status_code == 403

    def test_list_switches_empty(self, client, auth_headers):
        """Test listing switches when none exist (switches:read required)"""
        response = client.get("/switches", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert len(data) == 0

    def test_list_switches_requires_auth(self, client):
        """GET /switches returns 401 without a token (switches:read gate)"""
        assert client.get("/switches").status_code == 401

    def test_list_switches_with_data(
        self, client, sample_switch_data, test_db, auth_headers
    ):
        """Test listing switches with existing data (switches:read required)"""
        # Add switches to database
        switch1 = Switch(**sample_switch_data)
        test_db.add(switch1)

        switch2_data = sample_switch_data.copy()
        switch2_data["name"] = "Switch 2"
        switch2_data["ip_address"] = "192.168.1.2"
        switch2 = Switch(**switch2_data)
        test_db.add(switch2)

        test_db.commit()

        response = client.get("/switches", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert len(data) == 2

    def test_add_switch_with_custom_port(self, client, auth_headers):
        """Test adding switch with custom SSH port"""
        switch_data = {
            "name": "Custom Port Switch",
            "ip_address": "192.168.1.10",
            "username": "admin",
            "password": "password",
            "device_type": "hp_comware",  # optional; if omitted, auto-detect runs
            "port": 2222,
        }

        response = client.post("/switches", json=switch_data, headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "Custom Port Switch"

    def test_delete_switch_requires_auth(self, client):
        """DELETE /switches/{id} returns 401 without a token (RBAC)"""
        assert client.delete("/switches/1").status_code == 401

    def test_delete_switch_forbidden_for_non_admin(self, client, viewer_headers):
        """DELETE /switches/{id} returns 403 for a non-admin (RBAC)"""
        resp = client.delete("/switches/1", headers=viewer_headers)
        assert resp.status_code == 403

    def test_update_switch_requires_auth(self, client, sample_switch_data):
        """PUT /switches/{id} returns 401 without a token (RBAC)"""
        resp = client.put("/switches/1", json=sample_switch_data)
        assert resp.status_code == 401

    def test_update_switch_forbidden_for_non_admin(
        self, client, sample_switch_data, viewer_headers
    ):
        """PUT /switches/{id} returns 403 for a non-admin (RBAC)"""
        resp = client.put(
            "/switches/1", json=sample_switch_data, headers=viewer_headers
        )
        assert resp.status_code == 403


# ============================================
# Device Management Tests
# ============================================


@pytest.mark.integration
class TestDeviceEndpoints:
    """Test device management endpoints"""

    def test_list_devices_empty(self, client, auth_headers):
        """Test listing devices when none exist (devices:read required)"""
        response = client.get("/devices", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert len(data) == 0

    def test_list_devices_requires_auth(self, client):
        """GET /devices returns 401 without a token (devices:read gate)"""
        assert client.get("/devices").status_code == 401

    def test_list_devices_with_data(self, client, test_db, auth_headers):
        """Test listing devices with existing data (devices:read required)"""
        # Add devices to database
        device1 = Device(
            mac_address="00:11:22:33:44:55",
            ip_address="192.168.1.10",
            vendor="Cisco Systems",
            port="GE1/0/1",
            vlan="1",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
            is_active=True,
        )
        test_db.add(device1)

        device2 = Device(
            mac_address="AA:BB:CC:DD:EE:FF",
            ip_address="192.168.1.20",
            vendor="Dell Inc.",
            port="GE1/0/2",
            vlan="10",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
            is_active=False,
        )
        test_db.add(device2)

        test_db.commit()

        response = client.get("/devices", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert len(data) == 2

    def test_list_devices_active_only(self, client, test_db, auth_headers):
        """Test listing only active devices (devices:read required)"""
        # Add devices with different active states
        device1 = Device(
            mac_address="00:11:22:33:44:55", ip_address="192.168.1.10", is_active=True
        )
        device2 = Device(
            mac_address="AA:BB:CC:DD:EE:FF", ip_address="192.168.1.20", is_active=False
        )
        test_db.add(device1)
        test_db.add(device2)
        test_db.commit()

        response = client.get("/devices?active_only=true", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert len(data) == 1
        assert data[0]["is_active"] is True

    def test_list_devices_filter_by_switch_id(self, client, test_db, auth_headers):
        """/devices?switch_id=X returns only devices on the requested switch."""
        from netmapper.database import Switch

        sw_a = Switch(
            name="sw-a",
            ip_address="10.0.0.1",
            device_type="cisco_ios",
            username="admin",
            password="x",
        )
        sw_b = Switch(
            name="sw-b",
            ip_address="10.0.0.2",
            device_type="cisco_ios",
            username="admin",
            password="x",
        )
        test_db.add_all([sw_a, sw_b])
        test_db.commit()
        test_db.refresh(sw_a)
        test_db.refresh(sw_b)

        dev_a = Device(
            mac_address="00:11:22:33:44:55",
            ip_address="192.168.1.10",
            switch_id=sw_a.id,
            is_active=True,
        )
        dev_b = Device(
            mac_address="AA:BB:CC:DD:EE:FF",
            ip_address="192.168.1.20",
            switch_id=sw_b.id,
            is_active=True,
        )
        dev_orphan = Device(
            mac_address="00:00:00:00:00:01",
            ip_address="192.168.1.99",
            switch_id=None,
            is_active=True,
        )
        test_db.add_all([dev_a, dev_b, dev_orphan])
        test_db.commit()

        response = client.get(f"/devices?switch_id={sw_a.id}", headers=auth_headers)
        assert response.status_code == 200
        data = response.json()
        macs = sorted(d["mac_address"] for d in data)
        assert macs == [
            "00:11:22:33:44:55"
        ], f"Expected only sw-a's device, got: {data}"

    def test_get_device_by_id(self, client, test_db, auth_headers):
        """Test retrieving specific device by ID (devices:read required)"""
        device = Device(
            mac_address="00:11:22:33:44:55",
            ip_address="192.168.1.10",
            vendor="Cisco Systems",
        )
        test_db.add(device)
        test_db.commit()
        test_db.refresh(device)

        response = client.get(f"/devices/{device.id}", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert data["id"] == device.id
        assert data["mac_address"] == "00:11:22:33:44:55"
        assert data["vendor"] == "Cisco Systems"

    def test_get_device_not_found(self, client, auth_headers):
        """Test retrieving non-existent device (devices:read required)"""
        response = client.get("/devices/9999", headers=auth_headers)

        assert response.status_code == 404
        assert "not found" in response.json()["detail"]

    def test_delete_device_success(self, client, test_db, auth_headers):
        """Test deleting a device"""
        device = Device(mac_address="00:11:22:33:44:55", ip_address="192.168.1.10")
        test_db.add(device)
        test_db.commit()
        test_db.refresh(device)

        response = client.delete(f"/devices/{device.id}", headers=auth_headers)

        assert response.status_code == 200
        assert "deleted successfully" in response.json()["message"]

        # Verify device is deleted
        deleted_device = test_db.query(Device).filter(Device.id == device.id).first()
        assert deleted_device is None

    def test_delete_device_not_found(self, client, auth_headers):
        """Test deleting non-existent device"""
        response = client.delete("/devices/9999", headers=auth_headers)

        assert response.status_code == 404
        assert "not found" in response.json()["detail"]

    def test_delete_device_requires_auth(self, client):
        """DELETE /devices/{id} returns 401 without a token (RBAC)"""
        assert client.delete("/devices/1").status_code == 401

    def test_delete_device_forbidden_for_non_admin(self, client, viewer_headers):
        """DELETE /devices/{id} returns 403 for a non-admin (RBAC)"""
        resp = client.delete("/devices/1", headers=viewer_headers)
        assert resp.status_code == 403


# ============================================
# Network Scan Tests
# ============================================


@pytest.mark.integration
class TestScanEndpoint:
    """Test network scanning endpoint.

    POST /scan returns 202 Accepted with {scan_id, status: 'queued'}
    and dispatches the actual scan to a FastAPI BackgroundTask. In the test
    suite we patch ``main.SessionLocal`` so the background task uses the
    same in-memory test DB as the request session. Without this patch the
    background task would open the real file-backed DB and the test's
    in-memory session would not see the scan results.
    """

    def test_scan_requires_auth(self, client):
        """POST /scan returns 401 without a token (RBAC)"""
        assert client.post("/scan").status_code == 401

    def test_scan_forbidden_for_non_admin(self, client, viewer_headers):
        """POST /scan returns 403 for a non-admin user (RBAC)"""
        assert client.post("/scan", headers=viewer_headers).status_code == 403

    def test_scan_no_switches_configured(self, client, test_db, auth_headers):
        """POST /scan returns 202 queued even when no switches are configured."""
        with patch("netmapper.main.SessionLocal", return_value=test_db):
            response = client.post("/scan", headers=auth_headers)

        assert response.status_code == 202
        data = response.json()
        assert "scan_id" in data
        assert data["status"] == "queued"

    @patch("netmapper.main.ScannerFactory")
    def test_scan_with_switch_success(
        self, mock_scanner_class, client, sample_switch_data, test_db, auth_headers
    ):
        """Test successful network scan returns 202 and background task runs."""
        # Add a switch to database
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()

        # Mock scanner to return sample devices
        mock_scanner = mock_scanner_class.create.return_value
        mock_scanner.get_device_info.return_value = {}
        mock_scanner.get_lldp_neighbors.return_value = []
        mock_scanner.scan.return_value = [
            {
                "mac_address": "00:11:22:33:44:55",
                "ip_address": "192.168.1.10",
                "vlan": "1",
                "port": "GE1/0/1",
            },
            {
                "mac_address": "AA:BB:CC:DD:EE:FF",
                "ip_address": "192.168.1.20",
                "vlan": "10",
                "port": "GE1/0/2",
            },
        ]

        with patch("netmapper.main.SessionLocal", return_value=test_db):
            response = client.post("/scan", headers=auth_headers)

        assert response.status_code == 202
        data = response.json()
        assert "scan_id" in data
        assert data["status"] == "queued"

        # Verify scanner was called with correct credentials (background ran).
        # auth_method + ssh_key fields are passed as
        # kwargs (default values when the switch was created without them).
        mock_scanner_class.create.assert_called_once_with(
            device_type=ANY,
            host=sample_switch_data["ip_address"],
            username=sample_switch_data["username"],
            password=sample_switch_data["password"],
            port=sample_switch_data["port"],
            auth_method=ANY,
            ssh_key_private=ANY,
            ssh_key_passphrase=ANY,
            # New switches follow the global default; resolved at connect.
            ssh_profile="default",
        )

    @patch("netmapper.main.ScannerFactory")
    def test_scan_updates_existing_device(
        self, mock_scanner_class, client, sample_switch_data, test_db, auth_headers
    ):
        """Test that scan background task updates existing devices."""
        # Add a switch
        switch = Switch(**sample_switch_data)
        test_db.add(switch)

        # Add an existing device
        existing_device = Device(
            mac_address="00:11:22:33:44:55",
            ip_address="192.168.1.99",  # Old IP
            port="GE1/0/99",  # Old port
            vlan="99",  # Old VLAN
            is_active=False,
        )
        test_db.add(existing_device)
        test_db.commit()

        # Mock scanner to return updated device info
        mock_scanner = mock_scanner_class.create.return_value
        mock_scanner.get_device_info.return_value = {}
        mock_scanner.get_lldp_neighbors.return_value = []
        mock_scanner.scan.return_value = [
            {
                "mac_address": "00:11:22:33:44:55",
                "ip_address": "192.168.1.10",  # New IP
                "vlan": "1",  # New VLAN
                "port": "GE1/0/1",  # New port
            }
        ]

        with patch("netmapper.main.SessionLocal", return_value=test_db):
            response = client.post("/scan", headers=auth_headers)

        assert response.status_code == 202

        # Verify device was updated (background task ran with test_db)
        test_db.expire_all()
        updated_device = (
            test_db.query(Device)
            .filter(Device.mac_address == "00:11:22:33:44:55")
            .first()
        )

        assert updated_device.ip_address == "192.168.1.10"
        assert updated_device.port == "GE1/0/1"
        assert updated_device.vlan == "1"
        assert updated_device.is_active is True

    @patch("netmapper.main.ScannerFactory")
    def test_scan_creates_new_device(
        self, mock_scanner_class, client, sample_switch_data, test_db, auth_headers
    ):
        """Test that scan background task creates new devices."""
        # Add a switch
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()

        # Mock scanner to return new device
        mock_scanner = mock_scanner_class.create.return_value
        mock_scanner.get_device_info.return_value = {}
        mock_scanner.get_lldp_neighbors.return_value = []
        mock_scanner.scan.return_value = [
            {
                "mac_address": "00:11:22:33:44:55",
                "ip_address": "192.168.1.10",
                "vlan": "1",
                "port": "GE1/0/1",
            }
        ]

        with patch("netmapper.main.SessionLocal", return_value=test_db):
            response = client.post("/scan", headers=auth_headers)

        assert response.status_code == 202

        # Verify new device was created (background task ran with test_db)
        test_db.expire_all()
        new_device = (
            test_db.query(Device)
            .filter(Device.mac_address == "00:11:22:33:44:55")
            .first()
        )

        assert new_device is not None
        assert new_device.ip_address == "192.168.1.10"
        assert new_device.is_active is True

    @patch("netmapper.main.ScannerFactory")
    def test_scan_updates_switch_last_scan(
        self, mock_scanner_class, client, sample_switch_data, test_db, auth_headers
    ):
        """Test that scan background task updates switch last_scan timestamp."""
        # Add a switch
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()
        test_db.refresh(switch)

        # Save the id BEFORE the scan (background task calls db.close() which
        # detaches ORM objects - accessing switch.id after that raises
        # DetachedInstanceError, so we capture it now).
        switch_id = switch.id
        original_last_scan = switch.last_scan

        # Mock scanner
        mock_scanner = mock_scanner_class.create.return_value
        mock_scanner.get_device_info.return_value = {}
        mock_scanner.get_lldp_neighbors.return_value = []
        mock_scanner.scan.return_value = []

        with patch("netmapper.main.SessionLocal", return_value=test_db):
            response = client.post("/scan", headers=auth_headers)

        assert response.status_code == 202

        # Re-query the switch (session was closed by the background task).
        updated_switch = test_db.query(Switch).filter(Switch.id == switch_id).first()
        assert updated_switch is not None
        assert updated_switch.last_scan != original_last_scan
        assert updated_switch.last_scan is not None

    @patch("netmapper.main.ScannerFactory")
    def test_scan_skips_inactive_switches(
        self, mock_scanner_class, client, sample_switch_data, test_db, auth_headers
    ):
        """POST /scan returns 202 even when all switches are inactive.

        The background task handles the no-active-switches path and marks
        the scan history row as success with switch_count=0.
        """
        # Add inactive switch
        switch = Switch(**sample_switch_data)
        switch.is_active = False
        test_db.add(switch)
        test_db.commit()

        with patch("netmapper.main.SessionLocal", return_value=test_db):
            response = client.post("/scan", headers=auth_headers)

        assert response.status_code == 202
        data = response.json()
        assert "scan_id" in data
        assert data["status"] == "queued"

        # Scanner should not be called (no active switches)
        mock_scanner_class.create.assert_not_called()

    @patch("netmapper.main.ScannerFactory")
    def test_scan_handles_duplicate_macs_in_same_scan(
        self, mock_scanner_class, client, sample_switch_data, test_db, auth_headers
    ):
        """Test that scan background task deduplicates MACs."""
        # Add a switch
        switch = Switch(**sample_switch_data)
        test_db.add(switch)
        test_db.commit()

        # Mock scanner to return duplicate MACs
        mock_scanner = mock_scanner_class.create.return_value
        mock_scanner.get_device_info.return_value = {}
        mock_scanner.get_lldp_neighbors.return_value = []
        mock_scanner.scan.return_value = [
            {
                "mac_address": "00:11:22:33:44:55",
                "ip_address": "192.168.1.10",
                "vlan": "1",
                "port": "GE1/0/1",
            },
            {
                "mac_address": "00:11:22:33:44:55",  # Duplicate
                "ip_address": "192.168.1.10",
                "vlan": "1",
                "port": "GE1/0/1",
            },
        ]

        with patch("netmapper.main.SessionLocal", return_value=test_db):
            response = client.post("/scan", headers=auth_headers)

        assert response.status_code == 202

        # Should only create one device, not two
        test_db.expire_all()
        devices_in_db = (
            test_db.query(Device)
            .filter(Device.mac_address == "00:11:22:33:44:55")
            .all()
        )
        assert len(devices_in_db) == 1


# ============================================
# Error Handling Tests
# ============================================


@pytest.mark.integration
class TestAPIErrorHandling:
    """Test API error handling"""

    def test_invalid_endpoint(self, client):
        """Test accessing non-existent endpoint"""
        response = client.get("/nonexistent")

        assert response.status_code == 404

    def test_method_not_allowed(self, client):
        """Test using wrong HTTP method"""
        response = client.put("/health")

        assert response.status_code == 405

    def test_invalid_json(self, client):
        """Test sending invalid JSON"""
        response = client.post(
            "/switches",
            data="invalid json",
            headers={"Content-Type": "application/json"},
        )

        assert response.status_code == 422
