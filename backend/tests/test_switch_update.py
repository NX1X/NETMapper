"""Tests for PUT /switches/{switch_id}.

The API never returns stored credentials, so an edit must be able to leave
the password / SSH key blank and keep the stored secret. Omitted fields keep
their stored values, and the duplicate-IP rule from create also applies.
"""

import json

import pytest

from netmapper.database import AuditLog, Switch

FAKE_PEM_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0Z3VS5JJcds3xHn/ygWep4PAtesOLfMWMHrLIHQPlVj7r+\n"
    "-----END RSA PRIVATE KEY-----\n"
)
NEW_PEM_KEY = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
    "-----END OPENSSH PRIVATE KEY-----\n"
)


def _create(client, headers, **overrides):
    payload = {
        "name": "Edit Me",
        "ip_address": "10.20.0.1",
        "username": "admin",
        "password": "stored-pw",
        # Explicit device_type so POST never tries SSH auto-detect.
        "device_type": "hp_comware",
        "port": 22,
    }
    payload.update(overrides)
    resp = client.post("/switches", json=payload, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()["id"]


def _reload(test_db, switch_id):
    test_db.expire_all()
    return test_db.query(Switch).filter(Switch.id == switch_id).one()


def _ui_edit_body(**overrides):
    """The body the frontend sends on edit with blank credential fields."""
    body = {
        "name": "Edit Me",
        "ip_address": "10.20.0.1",
        "username": "admin",
        "port": 22,
        "device_type": "hp_comware",
        "auth_method": "password",
    }
    body.update(overrides)
    return body


@pytest.mark.integration
class TestSwitchUpdate:
    def test_edit_without_password_keeps_stored_password(
        self, client, test_db, auth_headers
    ):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(name="Renamed"),
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["name"] == "Renamed"
        sw = _reload(test_db, sid)
        assert sw.name == "Renamed"
        assert sw.password == "stored-pw"

    def test_empty_or_null_password_keeps_stored_password(
        self, client, test_db, auth_headers
    ):
        sid = _create(client, auth_headers)
        for blank in ("", None):
            resp = client.put(
                f"/switches/{sid}",
                json=_ui_edit_body(password=blank),
                headers=auth_headers,
            )
            assert resp.status_code == 200, resp.text
            assert _reload(test_db, sid).password == "stored-pw"

    def test_edit_with_new_password_replaces_it(self, client, test_db, auth_headers):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(password="new-pw"),
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        assert _reload(test_db, sid).password == "new-pw"

    def test_password_stays_encrypted_at_rest(self, client, test_db, auth_headers):
        from sqlalchemy import text

        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(password="new-pw"),
            headers=auth_headers,
        )
        assert resp.status_code == 200
        raw = test_db.execute(
            text("SELECT password FROM switches WHERE id = :id"), {"id": sid}
        ).scalar_one()
        assert raw != "new-pw"
        assert "new-pw" not in raw

    def test_switch_to_ssh_key_without_any_key_is_422(
        self, client, test_db, auth_headers
    ):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(auth_method="ssh_key"),
            headers=auth_headers,
        )
        assert resp.status_code == 422
        assert resp.json()["detail"] == (
            "auth_method='ssh_key' requires ssh_key_private"
        )
        sw = _reload(test_db, sid)
        assert sw.auth_method == "password"
        assert sw.password == "stored-pw"

    def test_switch_to_ssh_key_with_key_succeeds(self, client, test_db, auth_headers):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(auth_method="ssh_key", ssh_key_private=FAKE_PEM_KEY),
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["has_ssh_key"] is True
        sw = _reload(test_db, sid)
        assert sw.auth_method == "ssh_key"
        assert sw.ssh_key_private == FAKE_PEM_KEY

    def test_ssh_key_switch_edit_without_key_keeps_key(
        self, client, test_db, auth_headers
    ):
        sid = _create(
            client,
            auth_headers,
            password=None,
            auth_method="ssh_key",
            ssh_key_private=FAKE_PEM_KEY,
            ssh_key_passphrase="key-pass",
        )
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(auth_method="ssh_key", username="ops"),
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["has_ssh_key"] is True
        assert "ssh_key_private" not in body
        assert "ssh_key_passphrase" not in body
        sw = _reload(test_db, sid)
        assert sw.username == "ops"
        assert sw.auth_method == "ssh_key"
        assert sw.ssh_key_private == FAKE_PEM_KEY
        assert sw.ssh_key_passphrase == "key-pass"

    def test_ssh_key_switch_edit_with_new_key_replaces_it(
        self, client, test_db, auth_headers
    ):
        sid = _create(
            client,
            auth_headers,
            password=None,
            auth_method="ssh_key",
            ssh_key_private=FAKE_PEM_KEY,
        )
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(
                auth_method="ssh_key",
                ssh_key_private=NEW_PEM_KEY,
                ssh_key_passphrase="new-pass",
            ),
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        sw = _reload(test_db, sid)
        assert sw.ssh_key_private == NEW_PEM_KEY
        assert sw.ssh_key_passphrase == "new-pass"

    def test_omitted_auth_method_keeps_stored_one(self, client, test_db, auth_headers):
        sid = _create(
            client,
            auth_headers,
            password=None,
            auth_method="ssh_key",
            ssh_key_private=FAKE_PEM_KEY,
        )
        resp = client.put(
            f"/switches/{sid}", json={"name": "Only name"}, headers=auth_headers
        )
        assert resp.status_code == 200, resp.text
        sw = _reload(test_db, sid)
        assert sw.name == "Only name"
        assert sw.auth_method == "ssh_key"
        assert sw.ssh_key_private == FAKE_PEM_KEY
        assert sw.ip_address == "10.20.0.1"
        assert sw.username == "admin"
        assert sw.port == 22
        assert sw.device_type == "hp_comware"

    def test_ssh_key_switch_back_to_password_without_password_is_422(
        self, client, test_db, auth_headers
    ):
        # An ssh_key switch is stored with an empty password.
        sid = _create(
            client,
            auth_headers,
            password=None,
            auth_method="ssh_key",
            ssh_key_private=FAKE_PEM_KEY,
        )
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(auth_method="password"),
            headers=auth_headers,
        )
        assert resp.status_code == 422
        assert resp.json()["detail"] == "auth_method='password' requires password"

    def test_unknown_auth_method_is_422(self, client, auth_headers):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(auth_method="telnet"),
            headers=auth_headers,
        )
        assert resp.status_code == 422

    @pytest.mark.parametrize("device_type_field", ["omit", "null"])
    def test_device_type_preserved_when_omitted(
        self, client, test_db, auth_headers, device_type_field
    ):
        sid = _create(client, auth_headers, device_type="cisco_ios")
        body = _ui_edit_body(name="Keep type")
        if device_type_field == "omit":
            body.pop("device_type")
        else:
            body["device_type"] = None
        resp = client.put(f"/switches/{sid}", json=body, headers=auth_headers)
        assert resp.status_code == 200, resp.text
        assert resp.json()["device_type"] == "cisco_ios"
        assert _reload(test_db, sid).device_type == "cisco_ios"

    def test_device_type_can_be_changed(self, client, test_db, auth_headers):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(device_type="cisco_ios"),
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        assert _reload(test_db, sid).device_type == "cisco_ios"

    def test_duplicate_ip_is_400(self, client, test_db, auth_headers):
        _create(client, auth_headers, name="Other", ip_address="10.20.0.2")
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(ip_address="10.20.0.2"),
            headers=auth_headers,
        )
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Switch with this IP already exists"
        assert _reload(test_db, sid).ip_address == "10.20.0.1"

    def test_same_ip_is_200(self, client, auth_headers):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(ip_address="10.20.0.1", port=2222),
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text

    def test_new_unused_ip_is_200(self, client, test_db, auth_headers):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(ip_address="10.20.0.9"),
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        assert _reload(test_db, sid).ip_address == "10.20.0.9"

    def test_unknown_id_is_404(self, client, auth_headers):
        resp = client.put(
            "/switches/999999",
            json=_ui_edit_body(password="pw"),
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_update_audit_has_no_secrets(self, client, test_db, auth_headers):
        sid = _create(client, auth_headers)
        resp = client.put(
            f"/switches/{sid}",
            json=_ui_edit_body(
                password="audit-secret-pw",
                auth_method="ssh_key",
                ssh_key_private=FAKE_PEM_KEY,
                ssh_key_passphrase="audit-secret-pass",
            ),
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        test_db.expire_all()
        rows = test_db.query(AuditLog).filter(AuditLog.action == "switch.update").all()
        assert len(rows) == 1
        dumped = json.dumps(rows[0].context)
        assert "audit-secret-pw" not in dumped
        assert "audit-secret-pass" not in dumped
        assert "PRIVATE KEY" not in dumped
