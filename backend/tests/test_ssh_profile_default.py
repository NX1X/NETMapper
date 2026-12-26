"""Global default SSH profile, the legacy profile in the API, and the bulk
change (POST /switches/ssh-profile)."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from netmapper import ssh_profiles as sp


def _payload(**overrides):
    payload = {
        "name": "sw",
        "ip_address": "10.30.0.1",
        "username": "admin",
        "password": "stored-pw",
        "device_type": "hp_procurve",
        "port": 22,
    }
    payload.update(overrides)
    return payload


def _audits(test_db, action):
    from netmapper.database import AuditLog

    test_db.expire_all()
    return test_db.query(AuditLog).filter(AuditLog.action == action).all()


def _create(client, headers, idx, **overrides):
    resp = client.post(
        "/switches",
        json=_payload(name=f"sw{idx}", ip_address=f"10.30.0.{idx}", **overrides),
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _set_default(client, headers, value):
    return client.put(
        "/admin/settings",
        json={"values": {"ssh_profile_default": value}},
        headers=headers,
    )


@pytest.mark.unit
class TestEffectiveProfile:
    def test_default_resolves_to_global(self):
        assert sp.effective_profile("default", "cisco_ios", "strict") == "strict"
        assert sp.effective_profile(None, "cisco_ios", "compat") == "compat"
        assert sp.effective_profile("default", "cisco_ios", "legacy") == "legacy"
        assert sp.effective_profile("default", "extreme", "legacy") == "legacy"

    def test_global_legacy_falls_back_to_compat(self):
        assert sp.effective_profile("default", "dell_os10", "legacy") == "compat"
        assert sp.effective_profile("default", None, "legacy") == "compat"

    def test_explicit_values_win(self):
        for name in ("strict", "compat", "legacy", "telnet"):
            assert sp.effective_profile(name, "cisco_ios", "legacy") == name

    def test_global_never_telnet(self):
        assert sp.normalize_global_profile("telnet") == "strict"
        assert sp.normalize_global_profile("bogus") == "strict"
        assert sp.normalize_global_profile(None) == "strict"

    def test_unreadable_setting_fails_closed(self):
        with patch(
            "netmapper.settings_registry.get", side_effect=RuntimeError("db down")
        ):
            assert sp.global_default_profile() == "strict"


@pytest.mark.integration
class TestLegacyApi:
    def test_create_legacy_writes_audit(self, client, auth_headers, test_db):
        body = _create(client, auth_headers, 1, ssh_profile="legacy")
        assert body["ssh_profile"] == "legacy"
        assert body["ssh_profile_effective"] == "legacy"
        rows = _audits(test_db, "switch.ssh_profile_change")
        assert [r.context["new_ssh_profile"] for r in rows] == ["legacy"]

    def test_legacy_unsupported_device_type_422(self, client, auth_headers):
        resp = client.post(
            "/switches",
            json=_payload(ssh_profile="legacy", device_type="dell_os10"),
            headers=auth_headers,
        )
        assert resp.status_code == 422
        assert "legacy" in resp.text.lower()

    def test_legacy_without_device_type_422(self, client, auth_headers):
        resp = client.post(
            "/switches",
            json=_payload(ssh_profile="legacy", device_type=None),
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_update_to_legacy_unsupported_422(self, client, auth_headers):
        sid = _create(client, auth_headers, 2, device_type="nokia_srl")["id"]
        resp = client.put(
            f"/switches/{sid}", json={"ssh_profile": "legacy"}, headers=auth_headers
        )
        assert resp.status_code == 422


@pytest.mark.integration
class TestGlobalDefault:
    def test_read_default(self, client, auth_headers, viewer_headers):
        resp = client.get("/switches/ssh-profile", headers=viewer_headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["default"] == "strict"
        assert "hp_procurve" in body["legacy_device_types"]
        assert "dell_os10" not in body["legacy_device_types"]
        assert "cisco_ios" in body["telnet_device_types"]

    def test_change_to_legacy_audited_and_applied(self, client, auth_headers, test_db):
        procurve = _create(client, auth_headers, 3)
        dell = _create(client, auth_headers, 4, device_type="dell_os10")
        assert procurve["ssh_profile_effective"] == "strict"

        resp = _set_default(client, auth_headers, "legacy")
        assert resp.status_code == 200, resp.text
        rows = _audits(test_db, "settings.ssh_profile_default_change")
        assert len(rows) == 1
        assert rows[0].context == {
            "old_ssh_profile": "strict",
            "new_ssh_profile": "legacy",
        }
        assert (
            client.get("/switches/ssh-profile", headers=auth_headers).json()["default"]
            == "legacy"
        )
        listed = client.get("/switches", headers=auth_headers).json()
        items = listed["items"] if isinstance(listed, dict) else listed
        effective = {i["id"]: i["ssh_profile_effective"] for i in items}
        assert effective[procurve["id"]] == "legacy"
        # No legacy adapter for this vendor: compat.
        assert effective[dell["id"]] == "compat"

        # Back to strict: settings.update only, no extra row.
        assert _set_default(client, auth_headers, "strict").status_code == 200
        assert len(_audits(test_db, "settings.ssh_profile_default_change")) == 1

    def test_global_telnet_rejected(self, client, auth_headers):
        assert _set_default(client, auth_headers, "telnet").status_code == 400

    def test_non_admin_cannot_change(self, client, operator_headers):
        assert _set_default(client, operator_headers, "legacy").status_code == 403


@pytest.mark.integration
class TestBulkChange:
    def test_bulk_legacy(self, client, auth_headers, test_db):
        a = _create(client, auth_headers, 5)["id"]
        b = _create(client, auth_headers, 6, device_type="cisco_ios")["id"]
        c = _create(client, auth_headers, 7, ssh_profile="legacy")["id"]
        resp = client.post(
            "/switches/ssh-profile",
            json={"switch_ids": [a, b, c, 999999], "ssh_profile": "legacy"},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["updated"] == [a, b]
        assert body["unchanged"] == [c]
        assert body["not_found"] == [999999]
        rows = [
            r
            for r in _audits(test_db, "switch.ssh_profile_change")
            if r.context.get("bulk")
        ]
        assert sorted(int(r.target_id) for r in rows) == [a, b]
        assert all(r.context["new_ssh_profile"] == "legacy" for r in rows)
        listed = client.get("/switches", headers=auth_headers).json()
        items = listed["items"] if isinstance(listed, dict) else listed
        assert {i["id"]: i["ssh_profile"] for i in items}[b] == "legacy"

    def test_bulk_back_to_default(self, client, auth_headers):
        a = _create(client, auth_headers, 8, ssh_profile="compat")["id"]
        resp = client.post(
            "/switches/ssh-profile",
            json={"switch_ids": [a], "ssh_profile": "default"},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["updated"] == [a]

    def test_bulk_legacy_unsupported_changes_nothing(
        self, client, auth_headers, test_db
    ):
        a = _create(client, auth_headers, 9)["id"]
        b = _create(client, auth_headers, 10, device_type="dell_os10")["id"]
        resp = client.post(
            "/switches/ssh-profile",
            json={"switch_ids": [a, b], "ssh_profile": "legacy"},
            headers=auth_headers,
        )
        assert resp.status_code == 422
        detail = resp.json()["detail"]
        assert [s["id"] for s in detail["switches"]] == [b]
        listed = client.get("/switches", headers=auth_headers).json()
        items = listed["items"] if isinstance(listed, dict) else listed
        assert {i["id"]: i["ssh_profile"] for i in items}[a] == "default"

    def test_bulk_telnet_rejected(self, client, auth_headers):
        a = _create(client, auth_headers, 11)["id"]
        resp = client.post(
            "/switches/ssh-profile",
            json={"switch_ids": [a], "ssh_profile": "telnet"},
            headers=auth_headers,
        )
        assert resp.status_code == 422
        assert "per switch" in resp.text

    def test_bulk_leaving_telnet_moves_port(self, client, auth_headers):
        payload = _payload(name="t", ip_address="10.30.0.50", ssh_profile="telnet")
        payload.pop("port")
        sid = client.post("/switches", json=payload, headers=auth_headers).json()["id"]
        resp = client.post(
            "/switches/ssh-profile",
            json={"switch_ids": [sid], "ssh_profile": "compat"},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        listed = client.get("/switches", headers=auth_headers).json()
        items = listed["items"] if isinstance(listed, dict) else listed
        assert {i["id"]: i["port"] for i in items}[sid] == 22

    def test_bulk_operator_allowed_viewer_forbidden(
        self, client, auth_headers, operator_headers, viewer_headers
    ):
        a = _create(client, auth_headers, 12)["id"]
        body = {"switch_ids": [a], "ssh_profile": "compat"}
        assert (
            client.post(
                "/switches/ssh-profile", json=body, headers=viewer_headers
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/switches/ssh-profile", json=body, headers=operator_headers
            ).status_code
            == 200
        )

    def test_bulk_empty_list_422(self, client, auth_headers):
        resp = client.post(
            "/switches/ssh-profile",
            json={"switch_ids": [], "ssh_profile": "compat"},
            headers=auth_headers,
        )
        assert resp.status_code == 422
