"""Tests for GET /search (command palette search, netmapper/search_api.py)."""

from __future__ import annotations

import pytest

from netmapper.database import (
    Alert,
    Device,
    Role,
    RolePermission,
    Switch,
    SwitchPort,
    User,
)
from netmapper.security import hash_password


@pytest.fixture
def search_data(test_db):
    sw = Switch(
        name="core-sw-01",
        ip_address="10.0.0.1",
        username="u",
        password="p",
        device_type="cisco_ios",
        hostname="core1.lab",
    )
    other = Switch(
        name="edge-sw-02",
        ip_address="10.0.0.2",
        username="u",
        password="p",
        device_type="cisco_ios",
    )
    test_db.add_all([sw, other])
    test_db.flush()
    test_db.add_all(
        [
            Device(
                mac_address="aa:bb:cc:dd:ee:01",
                ip_address="192.168.10.5",
                hostname="printer-2f",
                vendor="Brother",
                vlan="10",
                switch_id=sw.id,
            ),
            Device(
                mac_address="aa:bb:cc:dd:ee:02",
                ip_address="192.168.100.7",
                hostname="cam-lobby",
                vendor="Axis",
                vlan="100",
                switch_id=sw.id,
            ),
            Device(
                mac_address="11:22:33:44:55:66",
                ip_address="172.16.0.9",
                hostname="weird_name%",
                vendor="Acme",
                vlan="20",
            ),
            SwitchPort(
                switch_id=sw.id,
                if_index=1,
                name="GigabitEthernet1/0/24",
                alias="uplink to printer room",
            ),
            Alert(
                alert_type="new_device",
                severity="warning",
                title="New device printer-2f",
                message="A new device appeared on core-sw-01.",
            ),
        ]
    )
    test_db.commit()
    return sw


def _types(body):
    return [hit["type"] for hit in body["results"]]


def test_search_requires_auth(client):
    assert client.get("/search", params={"q": "core"}).status_code == 401


def test_search_finds_switch_by_name_and_ip(client, auth_headers, search_data):
    resp = client.get("/search", params={"q": "core-sw"}, headers=auth_headers)
    assert resp.status_code == 200
    switches = [h for h in resp.json()["results"] if h["type"] == "switch"]
    assert [h["label"] for h in switches] == ["core-sw-01"]
    assert switches[0]["ip_address"] == "10.0.0.1"
    assert switches[0]["switch_id"] == search_data.id

    resp = client.get("/search", params={"q": "10.0.0.2"}, headers=auth_headers)
    assert [h["label"] for h in resp.json()["results"] if h["type"] == "switch"] == [
        "edge-sw-02"
    ]


def test_search_finds_device_by_mac_in_any_format(client, auth_headers, search_data):
    for q in ("aa:bb:cc:dd:ee:01", "AABB.CCDD.EE01", "aa-bb-cc-dd-ee-01"):
        resp = client.get("/search", params={"q": q}, headers=auth_headers)
        assert resp.status_code == 200
        devices = [h for h in resp.json()["results"] if h["type"] == "device"]
        assert [d["mac_address"] for d in devices] == ["aa:bb:cc:dd:ee:01"], q
        assert devices[0]["label"] == "printer-2f"


def test_search_finds_device_by_vendor_and_hostname(client, auth_headers, search_data):
    resp = client.get("/search", params={"q": "axis"}, headers=auth_headers)
    assert [h["label"] for h in resp.json()["results"] if h["type"] == "device"] == [
        "cam-lobby"
    ]


def test_search_groups_in_fixed_order(client, auth_headers, search_data):
    # "printer" hits a device, a port alias and an alert.
    resp = client.get("/search", params={"q": "printer"}, headers=auth_headers)
    assert resp.status_code == 200
    assert _types(resp.json()) == ["device", "port", "alert"]
    port = resp.json()["results"][1]
    assert port["label"] == "GigabitEthernet1/0/24"
    assert port["switch_id"] == search_data.id
    assert "core-sw-01" in port["detail"]


def test_search_vlans_match_from_start(client, auth_headers, search_data):
    resp = client.get("/search", params={"q": "10"}, headers=auth_headers)
    vlans = [h for h in resp.json()["results"] if h["type"] == "vlan"]
    # Exact match first, then longer ids.
    assert [v["vlan"] for v in vlans] == ["10", "100"]
    assert vlans[0]["detail"] == "1 device"


def test_search_escapes_like_wildcards(client, auth_headers, search_data):
    # "%" must match a literal percent sign, not everything.
    resp = client.get("/search", params={"q": "e%"}, headers=auth_headers)
    assert resp.status_code == 200
    assert [h["label"] for h in resp.json()["results"]] == ["weird_name%"]


def test_search_limit_per_group(client, auth_headers, search_data):
    resp = client.get(
        "/search", params={"q": "aa:bb", "limit": 1}, headers=auth_headers
    )
    assert len([h for h in resp.json()["results"] if h["type"] == "device"]) == 1


@pytest.mark.parametrize(
    "params",
    [
        {"q": "a"},
        {"q": "x" * 101},
        {"q": "core", "limit": 0},
        {"q": "core", "limit": 11},
        {},
    ],
)
def test_search_validates_input(client, auth_headers, params):
    assert client.get("/search", params=params, headers=auth_headers).status_code == 422


def test_search_blank_after_strip_returns_nothing(client, auth_headers, search_data):
    resp = client.get("/search", params={"q": "   "}, headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json()["results"] == []


def test_search_viewer_sees_read_groups(client, viewer_headers, search_data):
    resp = client.get("/search", params={"q": "printer"}, headers=viewer_headers)
    assert resp.status_code == 200
    assert _types(resp.json()) == ["device", "port", "alert"]


def test_search_leaves_out_groups_without_permission(client, test_db, search_data):
    role = Role(name="alerts-only", description="Alerts only.", is_system=False)
    test_db.add(role)
    test_db.flush()
    test_db.add(RolePermission(role_id=role.id, permission_key="alerts:read"))
    test_db.add(
        User(
            username="alerts-user",
            hashed_password=hash_password("Alerts1234!"),
            role="alerts-only",
            role_id=role.id,
            is_active=True,
        )
    )
    test_db.commit()
    login = client.post(
        "/auth/login", data={"username": "alerts-user", "password": "Alerts1234!"}
    )
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    resp = client.get("/search", params={"q": "printer"}, headers=headers)
    assert resp.status_code == 200
    assert _types(resp.json()) == ["alert"]

    resp = client.get("/search", params={"q": "edge-sw"}, headers=headers)
    assert resp.json()["results"] == []


def test_search_is_rate_limited(client, auth_headers, search_data):
    from netmapper.search_api import SEARCH_RATE_LIMIT

    allowed = int(SEARCH_RATE_LIMIT.split("/")[0])
    for _ in range(allowed):
        assert (
            client.get("/search", params={"q": "zz"}, headers=auth_headers).status_code
            == 200
        )
    resp = client.get("/search", params={"q": "zz"}, headers=auth_headers)
    assert resp.status_code == 429
