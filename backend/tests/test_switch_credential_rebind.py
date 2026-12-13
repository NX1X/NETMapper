"""Stored switch credentials cannot be sent to a new host without the secret.

PUT /switches/{id} with a changed ip_address, port or username and a blank
password (or SSH key) is refused for non-admins. Host and port are validated
on create and update.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.integration


def _create(client, headers, **overrides):
    payload = {
        "name": "sw",
        "ip_address": "10.20.0.1",
        "username": "admin",
        "password": "stored-pw",
        "device_type": "cisco_ios",
        "port": 22,
    }
    payload.update(overrides)
    resp = client.post("/switches", json=payload, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()["id"]


class TestRebindNeedsSecret:
    @pytest.mark.parametrize(
        "change",
        [{"ip_address": "203.0.113.9"}, {"port": 2222}, {"username": "other"}],
    )
    def test_operator_without_password_422(
        self, client, test_db, auth_headers, operator_headers, change
    ):
        sid = _create(client, auth_headers)
        resp = client.put(f"/switches/{sid}", json=change, headers=operator_headers)
        assert resp.status_code == 422, resp.text
        from netmapper.database import Switch

        test_db.expire_all()
        sw = test_db.get(Switch, sid)
        assert sw.ip_address == "10.20.0.1"
        assert sw.port == 22

    def test_operator_with_password_ok(
        self, client, test_db, auth_headers, operator_headers
    ):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json={"ip_address": "10.20.0.2", "password": "fresh-pw"},
            headers=operator_headers,
        )
        assert resp.status_code == 200, resp.text

    def test_operator_unchanged_target_keeps_secret(
        self, client, auth_headers, operator_headers
    ):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json={"name": "renamed", "ip_address": "10.20.0.1", "port": 22},
            headers=operator_headers,
        )
        assert resp.status_code == 200, resp.text

    def test_admin_may_move_without_password(self, client, auth_headers):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}", json={"ip_address": "10.20.0.3"}, headers=auth_headers
        )
        assert resp.status_code == 200, resp.text

    def test_ssh_key_switch_needs_key(
        self, client, test_db, auth_headers, operator_headers
    ):
        from netmapper.database import Switch

        sid = _create(client, auth_headers)
        sw = test_db.get(Switch, sid)
        sw.auth_method = "ssh_key"
        sw.ssh_key_private = "-----BEGIN KEY-----x-----END KEY-----"
        test_db.commit()
        resp = client.put(
            f"/switches/{sid}",
            json={"ip_address": "10.20.0.4", "password": "pw-is-not-the-key"},
            headers=operator_headers,
        )
        assert resp.status_code == 422
        assert "SSH key" in resp.json()["detail"]


class TestHostAndPortValidation:
    @pytest.mark.parametrize(
        "ip",
        ["127.0.0.1", "169.254.169.254", "db", "localhost", "bad host!", "a" * 254],
    )
    def test_create_rejects_bad_host(self, client, auth_headers, ip):
        resp = client.post(
            "/switches",
            json={
                "name": "x",
                "ip_address": ip,
                "username": "u",
                "password": "p",
                "device_type": "cisco_ios",
            },
            headers=auth_headers,
        )
        assert resp.status_code == 422, resp.text

    @pytest.mark.parametrize("port", [0, 65536])
    def test_create_rejects_bad_port(self, client, auth_headers, port):
        resp = client.post(
            "/switches",
            json={
                "name": "x",
                "ip_address": "10.0.0.1",
                "username": "u",
                "password": "p",
                "device_type": "cisco_ios",
                "port": port,
            },
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_update_rejects_metadata_host_even_for_admin(self, client, auth_headers):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json={"ip_address": "169.254.169.254", "password": "p"},
            headers=auth_headers,
        )
        assert resp.status_code == 422
