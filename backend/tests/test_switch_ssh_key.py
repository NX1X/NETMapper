"""Tests for SSH key auth on Switch model.

Covers:
 - auth_method validation (POST and PUT /switches)
 - ssh_key_private is encrypted at rest / round-trips through EncryptedString
 - GET /switches response never leaks the raw key; has_ssh_key bool is correct
 - Invalid combinations return 422
"""

import pytest

FAKE_PEM_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0Z3VS5JJcds3xHn/ygWep4PAtesOLfMWMHrLIHQPlVj7r+\n"
    "-----END RSA PRIVATE KEY-----\n"
)


@pytest.fixture
def admin_headers(client, admin_user):
    resp = client.post(
        "/auth/login", data={"username": "test-admin", "password": "admin-pw"}
    )
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# POST /switches: auth_method validation
# ---------------------------------------------------------------------------


@pytest.mark.switch_credentials
class TestSwitchCreateAuthMethod:
    BASE = {
        "name": "Test Switch",
        "ip_address": "192.168.99.1",
        "username": "admin",
        "port": 22,
        "device_type": "mock",
    }

    def test_password_auth_requires_password(self, client, admin_headers):
        """Omitting password when auth_method='password' returns 422."""
        payload = {**self.BASE, "auth_method": "password"}  # no password field
        resp = client.post("/switches", json=payload, headers=admin_headers)
        assert resp.status_code == 422

    def test_ssh_key_auth_requires_ssh_key_private(self, client, admin_headers):
        """auth_method='ssh_key' without ssh_key_private returns 422."""
        payload = {**self.BASE, "auth_method": "ssh_key", "password": None}
        resp = client.post("/switches", json=payload, headers=admin_headers)
        assert resp.status_code == 422

    def test_unknown_auth_method_returns_422(self, client, admin_headers):
        """An unknown auth_method value returns 422."""
        payload = {**self.BASE, "auth_method": "telnet", "password": "pw"}
        resp = client.post("/switches", json=payload, headers=admin_headers)
        assert resp.status_code == 422

    def test_password_auth_success(self, client, admin_headers):
        """Standard password auth creates successfully."""
        payload = {**self.BASE, "auth_method": "password", "password": "secret"}
        resp = client.post("/switches", json=payload, headers=admin_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["auth_method"] == "password"
        assert data["has_ssh_key"] is False

    def test_ssh_key_auth_success(self, client, admin_headers):
        """auth_method='ssh_key' with a key creates successfully."""
        payload = {
            **self.BASE,
            "auth_method": "ssh_key",
            "ssh_key_private": FAKE_PEM_KEY,
        }
        resp = client.post("/switches", json=payload, headers=admin_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["auth_method"] == "ssh_key"
        assert data["has_ssh_key"] is True

    def test_get_response_does_not_leak_key(self, client, admin_headers, test_db):
        """GET /switches must never return ssh_key_private or ssh_key_passphrase."""
        payload = {
            **self.BASE,
            "ip_address": "192.168.99.2",
            "auth_method": "ssh_key",
            "ssh_key_private": FAKE_PEM_KEY,
            "ssh_key_passphrase": "passphrase123",
        }
        create_resp = client.post("/switches", json=payload, headers=admin_headers)
        assert create_resp.status_code == 200

        list_resp = client.get("/switches", headers=admin_headers)
        assert list_resp.status_code == 200
        for switch_data in list_resp.json():
            assert "ssh_key_private" not in switch_data
            assert "ssh_key_passphrase" not in switch_data
            assert "password" not in switch_data
            # The login name and port are returned; key material is not.
            assert switch_data["username"] == "admin"
            assert switch_data["port"] == 22
            assert switch_data["has_ssh_key"] is True
            assert "PRIVATE KEY" not in repr(switch_data)
            assert "passphrase123" not in repr(switch_data)

    def test_has_ssh_key_false_for_password_auth(self, client, admin_headers):
        """has_ssh_key must be False when no key was provided."""
        payload = {
            **self.BASE,
            "ip_address": "192.168.99.3",
            "auth_method": "password",
            "password": "secret",
        }
        resp = client.post("/switches", json=payload, headers=admin_headers)
        assert resp.status_code == 200
        assert resp.json()["has_ssh_key"] is False


# ---------------------------------------------------------------------------
# Key encryption round-trip (DB layer)
# ---------------------------------------------------------------------------


@pytest.mark.switch_credentials
class TestSshKeyEncryption:
    def test_key_stored_encrypted_in_db(self, test_db):
        """The raw PEM key must not appear in plaintext in the DB column."""
        from netmapper.database import Switch

        sw = Switch(
            name="enc-test",
            ip_address="10.99.99.1",
            username="admin",
            password="secret",
            device_type="mock",
            auth_method="ssh_key",
            ssh_key_private=FAKE_PEM_KEY,
        )
        test_db.add(sw)
        test_db.commit()
        test_db.refresh(sw)

        # The ORM should decrypt back to the original
        assert sw.ssh_key_private == FAKE_PEM_KEY

        # Inspect the raw column value via a text query - it must NOT be plain PEM
        from sqlalchemy import text

        row = test_db.execute(
            text("SELECT ssh_key_private FROM switches WHERE id = :id"),
            {"id": sw.id},
        ).fetchone()
        raw_value = row[0]
        # The raw stored value is the Fernet ciphertext (starts with "gAAAAA")
        # It must not be the plain PEM text
        assert raw_value != FAKE_PEM_KEY
        # Fernet tokens are base64url-encoded and start with "gAA"
        assert "BEGIN RSA PRIVATE KEY" not in (raw_value or "")
