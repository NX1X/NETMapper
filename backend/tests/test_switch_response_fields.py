"""GET /switches returns the login name and port, never a secret.

The switch edit form prefills ``username`` and ``port`` from the list. The
password, SNMP community (stored in the password column), SSH private key
and key passphrase must never appear in any switch response.
"""

import pytest

from netmapper.database import User
from netmapper.security import hash_password

SECRET_KEYS = {
    "password",
    "community",
    "snmp_community",
    "ssh_key_private",
    "ssh_key_passphrase",
    "private_key",
    "passphrase",
}

# SSH key switches are covered in test_switch_ssh_key.py, the one test file
# allowed to hold a fake PEM key.


def _assert_no_secrets(body: dict) -> None:
    leaked = SECRET_KEYS & set(body)
    assert not leaked, f"secret fields in switch response: {leaked}"
    assert "stored-pw" not in repr(body)


def _create(client, headers, **overrides):
    payload = {
        "name": "Fields Switch",
        "ip_address": "10.30.0.1",
        "username": "netops",
        "password": "stored-pw",
        "device_type": "hp_comware",
        "port": 2222,
    }
    payload.update(overrides)
    resp = client.post("/switches", json=payload, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.mark.integration
class TestSwitchResponseFields:
    def test_list_returns_username_and_port(self, client, auth_headers):
        _create(client, auth_headers)
        resp = client.get("/switches", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        [sw] = resp.json()
        assert sw["username"] == "netops"
        assert sw["port"] == 2222
        _assert_no_secrets(sw)

    def test_viewer_with_switches_read_sees_username(
        self, client, auth_headers, viewer_headers
    ):
        _create(client, auth_headers)
        resp = client.get("/switches", headers=viewer_headers)
        assert resp.status_code == 200, resp.text
        [sw] = resp.json()
        assert sw["username"] == "netops"
        assert sw["port"] == 2222
        _assert_no_secrets(sw)

    def test_snmp_switch_returns_no_community(self, client, auth_headers):
        _create(
            client,
            auth_headers,
            device_type="snmp",
            username="snmp-user",
            password="stored-pw",
            port=161,
        )
        [sw] = client.get("/switches", headers=auth_headers).json()
        assert sw["username"] == "snmp-user"
        assert sw["port"] == 161
        _assert_no_secrets(sw)

    def test_create_and_update_responses_have_same_shape(self, client, auth_headers):
        created = _create(client, auth_headers)
        assert created["username"] == "netops"
        assert created["port"] == 2222
        _assert_no_secrets(created)

        resp = client.put(
            f"/switches/{created['id']}",
            json={"username": "netops2", "port": 2200},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        updated = resp.json()
        assert updated["username"] == "netops2"
        assert updated["port"] == 2200
        _assert_no_secrets(updated)

        [listed] = client.get("/switches", headers=auth_headers).json()
        assert set(listed) == set(updated) == set(created)

    def test_list_requires_switches_read(self, client, test_db):
        """A role without switches:read still gets 403."""
        test_db.add(
            User(
                username="no-perms",
                hashed_password=hash_password("NoPerms1234!"),
                role="no-such-role",
                is_superuser=False,
                is_active=True,
            )
        )
        test_db.commit()
        login = client.post(
            "/auth/login", data={"username": "no-perms", "password": "NoPerms1234!"}
        )
        assert login.status_code == 200, login.text
        token = login.json()["access_token"]
        resp = client.get("/switches", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 403
        assert "switches:read" in resp.text
