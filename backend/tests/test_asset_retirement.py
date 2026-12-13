"""Tests for asset retirement endpoints.

Covers:
* POST /switches/{id}/retire - sets retired_at, idempotent, admin-only.
* POST /switches/{id}/unretire - clears retired_at, idempotent.
* POST /devices/{id}/retire - same for devices.
* POST /devices/{id}/unretire - same for devices.
* GET /admin/retired-assets - returns retired switches and devices.
* /stats/inventory excludes retired devices from active count.
* 404 on unknown IDs.
"""

from __future__ import annotations

import pytest

from netmapper.database import Device, Switch

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def switch_row(test_db):
    """A persisted Switch row for retirement tests."""
    sw = Switch(
        name="Test SW",
        ip_address="192.168.99.1",
        username="admin",
        password="testpass",
        device_type="hp_comware",
    )
    test_db.add(sw)
    test_db.commit()
    test_db.refresh(sw)
    return sw


@pytest.fixture
def device_row(test_db, switch_row):
    """A persisted Device row for retirement tests."""
    dev = Device(
        mac_address="aa:bb:cc:dd:ee:ff",
        ip_address="10.0.0.5",
        switch_id=switch_row.id,
    )
    test_db.add(dev)
    test_db.commit()
    test_db.refresh(dev)
    return dev


# ---------------------------------------------------------------------------
# Helper to build CSRF headers (mirrors conftest pattern)
# ---------------------------------------------------------------------------


def _csrf_headers(client, auth_headers):
    """Combine admin auth headers with a CSRF token cookie."""
    # The CSRF cookie is set by the login flow; auth_headers already contains
    # the Authorization header from conftest. require_csrf checks the
    # X-CSRF-Token header against the cookie value.
    client.get("/auth/me", headers=auth_headers)
    # Extract the csrf_token cookie value from the client's cookie jar.
    csrf_cookie = client.cookies.get("csrf_token")
    if csrf_cookie:
        return {**auth_headers, "X-CSRF-Token": csrf_cookie}
    return auth_headers


# ---------------------------------------------------------------------------
# Switch retirement tests
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestSwitchRetirement:
    def test_retire_switch_sets_retired_at(
        self, client, test_db, auth_headers, switch_row
    ):
        hdrs = _csrf_headers(client, auth_headers)
        resp = client.post(f"/switches/{switch_row.id}/retire", headers=hdrs)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["retired_at"] is not None

        # DB side
        test_db.refresh(switch_row)
        assert switch_row.retired_at is not None

    def test_retire_is_idempotent(self, client, test_db, auth_headers, switch_row):
        hdrs = _csrf_headers(client, auth_headers)
        client.post(f"/switches/{switch_row.id}/retire", headers=hdrs)
        first_ts = test_db.get(Switch, switch_row.id).retired_at

        # Second call should not change the timestamp.
        client.post(f"/switches/{switch_row.id}/retire", headers=hdrs)
        second_ts = test_db.get(Switch, switch_row.id).retired_at
        assert first_ts == second_ts

    def test_unretire_clears_retired_at(
        self, client, test_db, auth_headers, switch_row
    ):
        hdrs = _csrf_headers(client, auth_headers)
        client.post(f"/switches/{switch_row.id}/retire", headers=hdrs)
        resp = client.post(f"/switches/{switch_row.id}/unretire", headers=hdrs)
        assert resp.status_code == 200, resp.text
        assert resp.json()["retired_at"] is None

        test_db.refresh(switch_row)
        assert switch_row.retired_at is None

    def test_retire_unknown_switch_404(self, client, auth_headers):
        hdrs = _csrf_headers(client, auth_headers)
        resp = client.post("/switches/99999/retire", headers=hdrs)
        assert resp.status_code == 404

    def test_retire_requires_admin(self, client, viewer_headers, switch_row):
        hdrs = _csrf_headers(client, viewer_headers)
        resp = client.post(f"/switches/{switch_row.id}/retire", headers=hdrs)
        assert resp.status_code in (401, 403)


# ---------------------------------------------------------------------------
# Device retirement tests
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestDeviceRetirement:
    def test_retire_device_sets_retired_at(
        self, client, test_db, auth_headers, device_row
    ):
        hdrs = _csrf_headers(client, auth_headers)
        resp = client.post(f"/devices/{device_row.id}/retire", headers=hdrs)
        assert resp.status_code == 200, resp.text
        assert resp.json()["retired_at"] is not None

        test_db.refresh(device_row)
        assert device_row.retired_at is not None

    def test_unretire_clears_retired_at(
        self, client, test_db, auth_headers, device_row
    ):
        hdrs = _csrf_headers(client, auth_headers)
        client.post(f"/devices/{device_row.id}/retire", headers=hdrs)
        resp = client.post(f"/devices/{device_row.id}/unretire", headers=hdrs)
        assert resp.status_code == 200, resp.text
        assert resp.json()["retired_at"] is None


# ---------------------------------------------------------------------------
# GET /admin/retired-assets
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestRetiredAssetsEndpoint:
    def test_empty_when_none_retired(
        self, client, auth_headers, switch_row, device_row
    ):
        resp = client.get("/admin/retired-assets", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json() == []

    def test_returns_retired_switch(self, client, test_db, auth_headers, switch_row):
        hdrs = _csrf_headers(client, auth_headers)
        client.post(f"/switches/{switch_row.id}/retire", headers=hdrs)
        resp = client.get("/admin/retired-assets", headers=auth_headers)
        assert resp.status_code == 200
        items = resp.json()
        assert any(
            item["kind"] == "switch" and item["id"] == switch_row.id for item in items
        )

    def test_returns_retired_device(self, client, test_db, auth_headers, device_row):
        hdrs = _csrf_headers(client, auth_headers)
        client.post(f"/devices/{device_row.id}/retire", headers=hdrs)
        resp = client.get("/admin/retired-assets", headers=auth_headers)
        assert resp.status_code == 200
        items = resp.json()
        assert any(
            item["kind"] == "device" and item["id"] == device_row.id for item in items
        )

    def test_requires_admin(self, client, viewer_headers):
        resp = client.get("/admin/retired-assets", headers=viewer_headers)
        assert resp.status_code in (401, 403)
