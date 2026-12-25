"""GET /devices: optional ``limit`` / ``cursor`` pagination and ``q`` search.

Without ``limit`` and ``cursor`` the response must stay the full list in
``last_seen`` order, as old clients expect. The next-page cursor is sent in
the ``X-Next-Cursor`` header so the JSON body keeps its list shape.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta

import pytest

from netmapper.database import Device


def _add(db, n: int, **overrides):
    base = datetime(2026, 1, 1, 12, 0, 0)
    rows = []
    for i in range(n):
        fields = dict(
            mac_address=f"aa:bb:cc:00:00:{i:02x}",
            ip_address=f"10.9.0.{i + 1}",
            hostname=f"host-{i}",
            vendor="Acme",
            is_active=True,
            # Newer last_seen for lower ids, so last_seen order != id order.
            last_seen=base + timedelta(minutes=n - i),
            first_seen=base,
        )
        fields.update(overrides)
        rows.append(Device(**fields))
    db.add_all(rows)
    db.commit()
    return rows


def test_no_params_keeps_full_list_in_last_seen_order(client, test_db, auth_headers):
    _add(test_db, 5)
    resp = client.get("/devices", headers=auth_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body, list) and len(body) == 5
    seen = [d["last_seen"] for d in body]
    assert seen == sorted(seen, reverse=True)
    assert "X-Next-Cursor" not in resp.headers


def test_pages_walk_every_row_once_in_id_order(client, test_db, auth_headers):
    _add(test_db, 7)
    ids, cursor, pages = [], None, 0
    while True:
        params = {"limit": 3}
        if cursor:
            params["cursor"] = cursor
        resp = client.get("/devices", params=params, headers=auth_headers)
        assert resp.status_code == 200
        page = resp.json()
        assert isinstance(page, list)
        ids.extend(d["id"] for d in page)
        pages += 1
        cursor = resp.headers.get("X-Next-Cursor")
        if not cursor:
            break
    assert pages == 3
    assert ids == sorted(ids)
    assert len(ids) == len(set(ids)) == 7


def test_exact_multiple_has_no_cursor_on_last_page(client, test_db, auth_headers):
    _add(test_db, 4)
    first = client.get("/devices", params={"limit": 2}, headers=auth_headers)
    cursor = first.headers["X-Next-Cursor"]
    last = client.get(
        "/devices", params={"limit": 2, "cursor": cursor}, headers=auth_headers
    )
    assert len(last.json()) == 2
    assert "X-Next-Cursor" not in last.headers


def test_cursor_without_limit_returns_the_rest(client, test_db, auth_headers):
    _add(test_db, 5)
    first = client.get("/devices", params={"limit": 2}, headers=auth_headers)
    rest = client.get(
        "/devices",
        params={"cursor": first.headers["X-Next-Cursor"]},
        headers=auth_headers,
    )
    assert len(rest.json()) == 3
    assert "X-Next-Cursor" not in rest.headers


def test_device_added_between_pages_does_not_shift_rows(client, test_db, auth_headers):
    _add(test_db, 4)
    first = client.get("/devices", params={"limit": 2}, headers=auth_headers)
    first_ids = [d["id"] for d in first.json()]
    _add(test_db, 1, mac_address="aa:bb:cc:ff:ff:ff", ip_address="10.9.9.9")
    second = client.get(
        "/devices",
        params={"limit": 10, "cursor": first.headers["X-Next-Cursor"]},
        headers=auth_headers,
    )
    second_ids = [d["id"] for d in second.json()]
    assert not set(first_ids) & set(second_ids)
    assert len(second_ids) == 3


@pytest.mark.parametrize(
    "cursor",
    [
        "not base64 !!",
        base64.urlsafe_b64encode(b"x1:5").decode().rstrip("="),
        base64.urlsafe_b64encode(b"d1:abc").decode().rstrip("="),
        base64.urlsafe_b64encode(b"d1:-3").decode().rstrip("="),
    ],
)
def test_bad_cursor_is_400_invalid_cursor(client, auth_headers, cursor):
    resp = client.get(
        "/devices", params={"limit": 2, "cursor": cursor}, headers=auth_headers
    )
    assert resp.status_code == 400
    assert resp.json()["code"] == "invalid_cursor"


@pytest.mark.parametrize("limit", [0, 1001, -1])
def test_limit_bounds(client, auth_headers, limit):
    resp = client.get("/devices", params={"limit": limit}, headers=auth_headers)
    assert resp.status_code == 422
    assert resp.json()["code"] == "validation_error"


class TestSearch:
    @pytest.fixture
    def rows(self, test_db):
        return [
            *_add(
                test_db,
                1,
                mac_address="de:ad:be:ef:00:01",
                ip_address="192.168.5.10",
                hostname="Printer-Lobby",
                vendor="HP Inc",
            ),
            *_add(
                test_db,
                1,
                mac_address="00:11:22:33:44:55",
                ip_address="172.16.0.7",
                hostname="cam_100%",
                vendor="Axis",
            ),
            *_add(
                test_db,
                1,
                mac_address="66:77:88:99:aa:bb",
                ip_address=None,
                hostname=None,
                vendor=None,
            ),
        ]

    @pytest.mark.parametrize(
        "q, expected",
        [
            ("DE:AD", {"de:ad:be:ef:00:01"}),  # MAC, case-insensitive
            ("192.168.5", {"de:ad:be:ef:00:01"}),  # IP
            ("printer-lobby", {"de:ad:be:ef:00:01"}),  # hostname
            ("axis", {"00:11:22:33:44:55"}),  # vendor
            ("100%", {"00:11:22:33:44:55"}),  # % is literal
            ("cam_", {"00:11:22:33:44:55"}),  # _ is literal
            ("_", {"00:11:22:33:44:55"}),
            ("zzz-nothing", set()),
        ],
    )
    def test_q_matches(self, client, auth_headers, rows, q, expected):
        resp = client.get("/devices", params={"q": q}, headers=auth_headers)
        assert resp.status_code == 200
        assert {d["mac_address"] for d in resp.json()} == expected

    def test_blank_q_is_ignored(self, client, auth_headers, rows):
        resp = client.get("/devices", params={"q": "   "}, headers=auth_headers)
        assert len(resp.json()) == 3

    def test_q_with_pagination(self, client, auth_headers, rows):
        resp = client.get(
            "/devices", params={"q": ":", "limit": 2}, headers=auth_headers
        )
        assert len(resp.json()) == 2
        assert resp.headers.get("X-Next-Cursor")

    def test_q_too_long_is_422(self, client, auth_headers):
        resp = client.get("/devices", params={"q": "x" * 101}, headers=auth_headers)
        assert resp.status_code == 422


def test_viewer_can_page(client, test_db, viewer_headers):
    _add(test_db, 3)
    resp = client.get("/devices", params={"limit": 2}, headers=viewer_headers)
    assert resp.status_code == 200
    assert len(resp.json()) == 2
