"""HTTP API of the SSH host key store (netmapper/ssh_host_keys_api.py).

Covers:

1. GET for a switch and a DHCP source in every state (none, trusted,
   changed, unknown, not_applicable, 422 for a source without SSH).
2. GET /ssh-host-keys with the status and host filters.
3. Trust: 200, 409 (the pending key changed again), 422 (nothing pending).
4. Forget: 204.
5. Probe with a patched probe_host_key: pending, matched, timeouts (504)
   and refused connections (502); a probe never trusts a key by itself.
6. RBAC (viewer and operator 403, admin and a custom role with the
   permission allowed), CSRF, read-only API token refused.
7. Audit rows: written for trust, forget and probe, and part of the same
   transaction as the change.
8. uses_ssh on DHCP sources and ssh_host_key_status on GET /switches.
"""

from __future__ import annotations

import socket
from typing import Any, List

import paramiko
import pytest

from netmapper import ssh_host_keys as hk
from netmapper import ssh_host_keys_api as api
from netmapper.api_tokens import generate_token, hash_token
from netmapper.database import (
    ApiToken,
    AuditLog,
    DhcpSource,
    Role,
    RolePermission,
    SshHostKey,
    Switch,
    User,
)
from netmapper.security import hash_password
from tests._session import cookie_session

pytestmark = [pytest.mark.integration, pytest.mark.rbac]

KEY_A = b"\x00\x00\x00\x0bssh-ed25519" + b"A" * 32
KEY_B = b"\x00\x00\x00\x0bssh-ed25519" + b"B" * 32
KEY_C = b"\x00\x00\x00\x0bssh-ed25519" + b"C" * 32
PK_A = hk.PresentedKey.from_blob("ssh-ed25519", KEY_A)
PK_B = hk.PresentedKey.from_blob("ssh-ed25519", KEY_B)
PK_C = hk.PresentedKey.from_blob("ssh-ed25519", KEY_C)

SWITCH_IP = "10.20.0.7"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _add_switch(db, **kw) -> Switch:
    data = dict(
        name="sw-hostkey",
        ip_address=SWITCH_IP,
        username="admin",
        password="pw",
        device_type="cisco_ios",
        port=22,
    )
    data.update(kw)
    sw = Switch(**data)
    db.add(sw)
    db.commit()
    db.refresh(sw)
    return sw


def _add_source(db, **kw) -> DhcpSource:
    data = dict(
        name="core-dhcp",
        kind="cisco_ssh",
        hostname="10.40.0.1",
        port=None,
        username="u",
        password_enc="p",
        is_active=True,
    )
    data.update(kw)
    src = DhcpSource(**data)
    db.add(src)
    db.commit()
    db.refresh(src)
    return src


def _trusted(db, host=SWITCH_IP, port=22, key=PK_A) -> SshHostKey:
    """Store ``key`` as trusted (first use) for host:port."""
    now = hk._utcnow()
    row = SshHostKey(
        host=host,
        port=port,
        trusted_key_type=key.key_type,
        trusted_key_blob=key.blob_b64,
        trusted_fingerprint=key.fingerprint,
        trust_source=hk.TRUST_FIRST_USE,
        trusted_at=now,
        first_seen_at=now,
        last_seen_at=now,
        pending_count=0,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _changed(db, host=SWITCH_IP, port=22) -> SshHostKey:
    _trusted(db, host, port, PK_A)
    row = hk.stage_pending(db, host, port, PK_B)
    db.commit()
    db.refresh(row)
    return row


def _unknown(db, host=SWITCH_IP, port=22) -> SshHostKey:
    row = hk.stage_pending(db, host, port, PK_B)
    db.commit()
    db.refresh(row)
    return row


def _audit(db, action: str) -> List[AuditLog]:
    db.expire_all()
    return db.query(AuditLog).filter(AuditLog.action == action).all()


def _store_token(db, user: User, scope: str) -> str:
    plaintext, prefix = generate_token()
    db.add(
        ApiToken(
            user_id=user.id,
            name=f"hk-{scope}",
            token_hash=hash_token(plaintext),
            token_prefix=prefix,
            scope=scope,
        )
    )
    db.commit()
    return plaintext


def _login(client, username: str, password: str) -> str:
    resp = client.post("/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest.fixture
def custom_manager_headers(client, test_db):
    """Bearer headers of a user whose custom role has only switches:read and
    ssh_host_keys:manage."""
    role = Role(name="hostkey-admin", description="Host keys.", is_system=False)
    test_db.add(role)
    test_db.flush()
    for key in ("switches:read", hk.PERMISSION_MANAGE):
        test_db.add(RolePermission(role_id=role.id, permission_key=key))
    test_db.commit()
    user = User(
        username="hk-manager",
        hashed_password=hash_password("Manager123!"),
        role="hostkey-admin",
        role_id=role.id,
        is_superuser=False,
        is_active=True,
    )
    test_db.add(user)
    test_db.commit()
    token = _login(client, "hk-manager", "Manager123!")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def no_real_probe(monkeypatch):
    """Fail the test if a probe would open a real connection."""

    def _boom(*_a: Any, **_k: Any):
        raise AssertionError("probe_host_key was not patched")

    monkeypatch.setattr(hk, "probe_host_key", _boom)


def _patch_probe(monkeypatch, result: Any) -> List[tuple]:
    calls: List[tuple] = []

    def _fake(host, port, timeout=10.0):
        calls.append((host, port, timeout))
        if isinstance(result, BaseException):
            raise result
        return result

    monkeypatch.setattr(hk, "probe_host_key", _fake)
    return calls


# ---------------------------------------------------------------------------
# 1. GET for a switch and a DHCP source
# ---------------------------------------------------------------------------


class TestGetSwitchKey:
    def test_none(self, client, test_db, viewer_headers):
        sw = _add_switch(test_db)
        resp = client.get(f"/switches/{sw.id}/ssh-host-key", headers=viewer_headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body == {
            "id": None,
            "host": SWITCH_IP,
            "port": 22,
            "status": "none",
            "key_type": None,
            "fingerprint_sha256": None,
            "public_key_openssh": None,
            "trust_source": None,
            "trusted_at": None,
            "trusted_by": None,
            "first_seen_at": None,
            "last_seen_at": None,
            "pending": None,
        }

    def test_trusted(self, client, test_db, viewer_headers):
        sw = _add_switch(test_db)
        row = _trusted(test_db)
        body = client.get(
            f"/switches/{sw.id}/ssh-host-key", headers=viewer_headers
        ).json()
        assert body["id"] == row.id
        assert body["status"] == "trusted"
        assert body["key_type"] == "ssh-ed25519"
        assert body["fingerprint_sha256"] == PK_A.fingerprint
        assert body["public_key_openssh"] == f"ssh-ed25519 {PK_A.blob_b64}"
        assert body["trust_source"] == "first_use"
        assert body["trusted_at"].endswith("Z")
        assert body["pending"] is None

    def test_changed(self, client, test_db, viewer_headers):
        sw = _add_switch(test_db)
        _changed(test_db)
        body = client.get(
            f"/switches/{sw.id}/ssh-host-key", headers=viewer_headers
        ).json()
        assert body["status"] == "changed"
        assert body["fingerprint_sha256"] == PK_A.fingerprint
        pending = body["pending"]
        assert pending["fingerprint_sha256"] == PK_B.fingerprint
        assert pending["key_type"] == "ssh-ed25519"
        assert pending["reason"] == "changed"
        assert pending["seen_count"] == 1
        assert pending["public_key_openssh"] == f"ssh-ed25519 {PK_B.blob_b64}"
        assert pending["first_seen_at"] and pending["last_seen_at"]

    def test_unknown(self, client, test_db, viewer_headers):
        sw = _add_switch(test_db)
        _unknown(test_db)
        body = client.get(
            f"/switches/{sw.id}/ssh-host-key", headers=viewer_headers
        ).json()
        assert body["status"] == "unknown"
        assert body["fingerprint_sha256"] is None
        assert body["pending"]["reason"] == "unknown"

    def test_endpoint_uses_the_switch_port(self, client, test_db, viewer_headers):
        sw = _add_switch(test_db, port=2222)
        _trusted(test_db, port=22)
        body = client.get(
            f"/switches/{sw.id}/ssh-host-key", headers=viewer_headers
        ).json()
        assert body["port"] == 2222
        assert body["status"] == "none"

    def test_null_port_means_22(self, client, test_db, viewer_headers):
        sw = _add_switch(test_db, port=None)
        _trusted(test_db)
        body = client.get(
            f"/switches/{sw.id}/ssh-host-key", headers=viewer_headers
        ).json()
        assert body["port"] == 22
        assert body["status"] == "trusted"

    @pytest.mark.parametrize("device_type", ["snmp", "snmpv3", "snmp_mock", "mock"])
    def test_not_applicable(self, client, test_db, viewer_headers, device_type):
        sw = _add_switch(test_db, device_type=device_type)
        body = client.get(
            f"/switches/{sw.id}/ssh-host-key", headers=viewer_headers
        ).json()
        assert body["status"] == "not_applicable"
        assert body["id"] is None

    def test_missing_switch_404(self, client, viewer_headers):
        assert (
            client.get("/switches/999/ssh-host-key", headers=viewer_headers).status_code
            == 404
        )

    def test_needs_auth(self, client, test_db):
        sw = _add_switch(test_db)
        assert client.get(f"/switches/{sw.id}/ssh-host-key").status_code == 401


class TestGetDhcpSourceKey:
    def test_ssh_source_states(self, client, test_db, auth_headers):
        src = _add_source(test_db)
        url = f"/dhcp/sources/{src.id}/ssh-host-key"
        body = client.get(url, headers=auth_headers).json()
        assert (body["host"], body["port"], body["status"]) == (
            "10.40.0.1",
            22,
            "none",
        )
        _changed(test_db, host="10.40.0.1")
        body = client.get(url, headers=auth_headers).json()
        assert body["status"] == "changed"
        assert body["pending"]["fingerprint_sha256"] == PK_B.fingerprint

    def test_windows_ssh_and_winrm(self, client, test_db, auth_headers):
        ssh = _add_source(test_db, kind="windows", transport="ssh", name="w1")
        default = _add_source(test_db, kind="windows", transport=None, name="w2")
        winrm = _add_source(test_db, kind="windows", transport="winrm", name="w3")
        for src, code in ((ssh, 200), (default, 200), (winrm, 422)):
            resp = client.get(
                f"/dhcp/sources/{src.id}/ssh-host-key", headers=auth_headers
            )
            assert resp.status_code == code, (src.transport, resp.text)

    def test_non_ssh_kind_422(self, client, test_db, auth_headers):
        src = _add_source(test_db, kind="kea", hostname="kea.example")
        resp = client.get(f"/dhcp/sources/{src.id}/ssh-host-key", headers=auth_headers)
        assert resp.status_code == 422
        assert "does not connect over SSH" in resp.json()["detail"]

    def test_admin_only(self, client, test_db, viewer_headers, operator_headers):
        src = _add_source(test_db)
        for headers in (viewer_headers, operator_headers):
            resp = client.get(f"/dhcp/sources/{src.id}/ssh-host-key", headers=headers)
            assert resp.status_code == 403

    def test_missing_source_404(self, client, auth_headers):
        resp = client.get("/dhcp/sources/999/ssh-host-key", headers=auth_headers)
        assert resp.status_code == 404

    def test_uses_ssh_in_source_list(self, client, test_db, auth_headers):
        _add_source(test_db, name="ssh")
        _add_source(test_db, name="kea", kind="kea")
        _add_source(test_db, name="winrm", kind="windows", transport="winrm")
        _add_source(test_db, name="win-ssh", kind="windows", transport="ssh")
        rows = client.get("/dhcp/sources", headers=auth_headers).json()
        assert {r["name"]: r["uses_ssh"] for r in rows} == {
            "ssh": True,
            "kea": False,
            "winrm": False,
            "win-ssh": True,
        }


# ---------------------------------------------------------------------------
# 2. List
# ---------------------------------------------------------------------------


class TestList:
    def test_list_and_filters(self, client, test_db, auth_headers):
        _trusted(test_db, host="10.0.0.1")
        _changed(test_db, host="10.0.0.2")
        _unknown(test_db, host="10.0.0.3")
        _trusted(test_db, host="10.0.0.3", port=2222)

        rows = client.get("/ssh-host-keys", headers=auth_headers).json()
        assert [(r["host"], r["port"], r["status"]) for r in rows] == [
            ("10.0.0.1", 22, "trusted"),
            ("10.0.0.2", 22, "changed"),
            ("10.0.0.3", 22, "unknown"),
            ("10.0.0.3", 2222, "trusted"),
        ]

        def hosts(**params):
            resp = client.get("/ssh-host-keys", params=params, headers=auth_headers)
            assert resp.status_code == 200, resp.text
            return [(r["host"], r["port"]) for r in resp.json()]

        assert hosts(status="trusted") == [("10.0.0.1", 22), ("10.0.0.3", 2222)]
        assert hosts(status="changed") == [("10.0.0.2", 22)]
        assert hosts(status="unknown") == [("10.0.0.3", 22)]
        assert hosts(host="10.0.0.3") == [("10.0.0.3", 22), ("10.0.0.3", 2222)]
        # The host filter is normalised like the store (case, brackets).
        assert hosts(host="[10.0.0.1]") == [("10.0.0.1", 22)]
        assert hosts(host="10.0.0.3", status="trusted") == [("10.0.0.3", 2222)]

    def test_bad_status_422(self, client, auth_headers):
        resp = client.get(
            "/ssh-host-keys", params={"status": "bogus"}, headers=auth_headers
        )
        assert resp.status_code == 422

    def test_viewer_and_operator_403(self, client, viewer_headers, operator_headers):
        for headers in (viewer_headers, operator_headers):
            assert client.get("/ssh-host-keys", headers=headers).status_code == 403

    def test_custom_role_allowed(self, client, test_db, custom_manager_headers):
        _trusted(test_db)
        resp = client.get("/ssh-host-keys", headers=custom_manager_headers)
        assert resp.status_code == 200
        assert len(resp.json()) == 1


# ---------------------------------------------------------------------------
# 3. Trust
# ---------------------------------------------------------------------------


class TestTrust:
    def test_trust_changed_key(self, client, test_db, auth_headers, admin_user):
        row = _changed(test_db)
        resp = client.post(
            f"/ssh-host-keys/{row.id}/trust",
            json={"fingerprint_sha256": PK_B.fingerprint},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["status"] == "trusted"
        assert body["fingerprint_sha256"] == PK_B.fingerprint
        assert body["trust_source"] == "admin"
        assert body["trusted_by"] == admin_user.username
        assert body["pending"] is None

        audits = _audit(test_db, hk.AUDIT_TRUSTED)
        assert len(audits) == 1
        audit = audits[0]
        assert audit.target_type == "ssh_host_key"
        assert audit.target_id == str(row.id)
        assert audit.actor_username == admin_user.username
        assert audit.context["old_fingerprint"] == PK_A.fingerprint
        assert audit.context["new_fingerprint"] == PK_B.fingerprint
        assert audit.context["algorithm"] == "ssh-ed25519"
        assert audit.context["reason"] == "changed"

    def test_trust_unknown_key(self, client, test_db, auth_headers):
        row = _unknown(test_db)
        resp = client.post(
            f"/ssh-host-keys/{row.id}/trust",
            json={"fingerprint_sha256": PK_B.fingerprint},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["status"] == "trusted"

    def test_409_when_the_pending_key_changed_again(
        self, client, test_db, auth_headers
    ):
        row = _changed(test_db)
        # A newer connection saw a third key after the admin looked.
        hk.stage_pending(test_db, SWITCH_IP, 22, PK_C)
        test_db.commit()
        resp = client.post(
            f"/ssh-host-keys/{row.id}/trust",
            json={"fingerprint_sha256": PK_B.fingerprint},
            headers=auth_headers,
        )
        assert resp.status_code == 409, resp.text
        detail = resp.json()["detail"]
        assert detail["code"] == "ssh_host_key_pending_changed"
        assert detail["pending_fingerprint"] == PK_C.fingerprint
        test_db.expire_all()
        stored = test_db.get(SshHostKey, row.id)
        assert stored.trusted_fingerprint == PK_A.fingerprint
        assert _audit(test_db, hk.AUDIT_TRUSTED) == []

    def test_422_when_nothing_is_pending(self, client, test_db, auth_headers):
        row = _trusted(test_db)
        resp = client.post(
            f"/ssh-host-keys/{row.id}/trust",
            json={"fingerprint_sha256": PK_A.fingerprint},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_404(self, client, auth_headers):
        resp = client.post(
            "/ssh-host-keys/999/trust",
            json={"fingerprint_sha256": PK_A.fingerprint},
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_body_is_required(self, client, test_db, auth_headers):
        row = _changed(test_db)
        resp = client.post(
            f"/ssh-host-keys/{row.id}/trust", json={}, headers=auth_headers
        )
        assert resp.status_code == 422

    def test_audit_and_change_share_one_transaction(
        self, client, test_db, auth_headers, monkeypatch
    ):
        """If the audit write fails, the trust is not committed either."""
        row = _changed(test_db)
        row_id = row.id

        def _broken_audit(*_a: Any, **_k: Any):
            raise RuntimeError("audit down")

        monkeypatch.setattr(api, "write_audit", _broken_audit)
        with pytest.raises(RuntimeError):
            client.post(
                f"/ssh-host-keys/{row_id}/trust",
                json={"fingerprint_sha256": PK_B.fingerprint},
                headers=auth_headers,
            )
        # get_db closes (rolls back) the request session; do the same here.
        test_db.rollback()
        stored = test_db.get(SshHostKey, row_id)
        assert stored.trusted_fingerprint == PK_A.fingerprint
        assert stored.pending_fingerprint == PK_B.fingerprint


# ---------------------------------------------------------------------------
# 4. Forget
# ---------------------------------------------------------------------------


class TestForget:
    def test_forget(self, client, test_db, auth_headers):
        row = _changed(test_db)
        row_id = row.id
        resp = client.delete(f"/ssh-host-keys/{row_id}", headers=auth_headers)
        assert resp.status_code == 204
        assert resp.content == b""
        test_db.expire_all()
        assert test_db.get(SshHostKey, row_id) is None
        audits = _audit(test_db, hk.AUDIT_FORGOTTEN)
        assert len(audits) == 1
        assert audits[0].target_id == str(row_id)
        assert audits[0].context["trusted_fingerprint"] == PK_A.fingerprint
        assert audits[0].context["pending_fingerprint"] == PK_B.fingerprint

    def test_404(self, client, auth_headers):
        assert (
            client.delete("/ssh-host-keys/999", headers=auth_headers).status_code == 404
        )

    def test_audit_and_delete_share_one_transaction(
        self, client, test_db, auth_headers, monkeypatch
    ):
        row = _trusted(test_db)
        row_id = row.id
        monkeypatch.setattr(
            api, "write_audit", lambda *a, **k: (_ for _ in ()).throw(RuntimeError())
        )
        with pytest.raises(RuntimeError):
            client.delete(f"/ssh-host-keys/{row_id}", headers=auth_headers)
        test_db.rollback()
        assert test_db.get(SshHostKey, row_id) is not None


# ---------------------------------------------------------------------------
# 4b. Trust and forget clear the stored refusal of matching switches
# ---------------------------------------------------------------------------


def _refused(db, sw: Switch, code: str = hk.CODE_CHANGED) -> None:
    sw.status = "offline"
    sw.last_scan_status = "failure"
    sw.last_scan_error = "SSH host key changed. NETMapper did not log in."
    sw.last_scan_error_code = code
    db.commit()


class TestRefusalCleared:
    def test_trust_clears_the_refusal_of_the_matching_switch(
        self, client, test_db, auth_headers
    ):
        sw = _add_switch(test_db)
        # Same port, other host; and same host name, other SSH port.
        other_host = _add_switch(test_db, name="sw-other-host", ip_address="10.20.0.9")
        other_port = _add_switch(
            test_db, name="sw-other-port", ip_address="10.20.0.10", port=2222
        )
        for s in (sw, other_port, other_host):
            _refused(test_db, s)
        row = _changed(test_db)
        # A pending key for 10.20.0.10 on port 22 must not touch the switch
        # that connects to 10.20.0.10 on port 2222.
        other_row = _changed(test_db, host="10.20.0.10", port=22)
        assert (
            client.post(
                f"/ssh-host-keys/{other_row.id}/trust",
                json={"fingerprint_sha256": PK_B.fingerprint},
                headers=auth_headers,
            ).status_code
            == 200
        )

        resp = client.post(
            f"/ssh-host-keys/{row.id}/trust",
            json={"fingerprint_sha256": PK_B.fingerprint},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text

        test_db.expire_all()
        cleared = test_db.get(Switch, sw.id)
        assert cleared.last_scan_error_code is None
        assert cleared.last_scan_error == api.REFUSAL_CLEARED_TRUSTED
        # The result of the last scan stays until the next scan.
        assert cleared.last_scan_status == "failure"
        for s in (other_port, other_host):
            assert test_db.get(Switch, s.id).last_scan_error_code == hk.CODE_CHANGED

        audits = {a.target_id: a for a in _audit(test_db, hk.AUDIT_TRUSTED)}
        assert audits[str(row.id)].context["cleared_switch_ids"] == [sw.id]
        assert audits[str(row.id)].context["cleared_dhcp_source_ids"] == []
        assert audits[str(other_row.id)].context["cleared_switch_ids"] == []

        listed = client.get("/switches", headers=auth_headers).json()
        mine = next(r for r in listed if r["id"] == sw.id)
        assert mine["last_scan_error_code"] is None

    @pytest.mark.parametrize(
        "code", [hk.CODE_CHANGED, hk.CODE_UNKNOWN, hk.CODE_STORE_UNAVAILABLE]
    )
    def test_forget_clears_every_host_key_code(
        self, client, test_db, auth_headers, code
    ):
        sw = _add_switch(test_db)
        _refused(test_db, sw, code)
        row = _changed(test_db)
        resp = client.delete(f"/ssh-host-keys/{row.id}", headers=auth_headers)
        assert resp.status_code == 204
        test_db.expire_all()
        cleared = test_db.get(Switch, sw.id)
        assert cleared.last_scan_error_code is None
        assert cleared.last_scan_error == api.REFUSAL_CLEARED_FORGOTTEN
        audit = _audit(test_db, hk.AUDIT_FORGOTTEN)[0]
        assert audit.context["cleared_switch_ids"] == [sw.id]

    def test_other_errors_are_kept(self, client, test_db, auth_headers):
        sw = _add_switch(test_db)
        sw.last_scan_status = "failure"
        sw.last_scan_error = "Authentication failed"
        sw.last_scan_error_code = None
        test_db.commit()
        row = _changed(test_db)
        client.post(
            f"/ssh-host-keys/{row.id}/trust",
            json={"fingerprint_sha256": PK_B.fingerprint},
            headers=auth_headers,
        )
        test_db.expire_all()
        assert test_db.get(Switch, sw.id).last_scan_error == "Authentication failed"

    def test_trust_clears_a_dhcp_source(self, client, test_db, auth_headers):
        src = _add_source(test_db)
        src.last_error = "refused"
        src.last_error_code = hk.CODE_UNKNOWN
        test_db.commit()
        row = _unknown(test_db, host="10.40.0.1")
        resp = client.post(
            f"/ssh-host-keys/{row.id}/trust",
            json={"fingerprint_sha256": PK_B.fingerprint},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        test_db.expire_all()
        cleared = test_db.get(DhcpSource, src.id)
        assert cleared.last_error_code is None
        assert cleared.last_error == api.REFUSAL_CLEARED_TRUSTED
        audit = _audit(test_db, hk.AUDIT_TRUSTED)[0]
        assert audit.context["cleared_dhcp_source_ids"] == [src.id]

    def test_clear_and_trust_share_one_transaction(
        self, client, test_db, auth_headers, monkeypatch
    ):
        sw = _add_switch(test_db)
        _refused(test_db, sw)
        row = _changed(test_db)
        monkeypatch.setattr(
            api, "write_audit", lambda *a, **k: (_ for _ in ()).throw(RuntimeError())
        )
        with pytest.raises(RuntimeError):
            client.post(
                f"/ssh-host-keys/{row.id}/trust",
                json={"fingerprint_sha256": PK_B.fingerprint},
                headers=auth_headers,
            )
        test_db.rollback()
        test_db.expire_all()
        assert test_db.get(Switch, sw.id).last_scan_error_code == hk.CODE_CHANGED


# ---------------------------------------------------------------------------
# 5. Probe
# ---------------------------------------------------------------------------


class TestProbe:
    def test_probe_new_endpoint_stages_unknown_not_trusted(
        self, client, test_db, auth_headers, monkeypatch
    ):
        """Under accept-new a probe still does not trust the key by itself."""
        monkeypatch.setenv(hk.ENV_POLICY, hk.POLICY_ACCEPT_NEW)
        sw = _add_switch(test_db, port=2222)
        calls = _patch_probe(monkeypatch, PK_A)
        resp = client.post(
            f"/switches/{sw.id}/ssh-host-key/probe", headers=auth_headers
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["result"] == "pending"
        assert body["key_type"] == "ssh-ed25519"
        assert body["fingerprint_sha256"] == PK_A.fingerprint
        assert body["host_key"]["status"] == "unknown"
        assert body["host_key"]["fingerprint_sha256"] is None
        assert body["host_key"]["pending"]["fingerprint_sha256"] == PK_A.fingerprint
        assert calls == [(SWITCH_IP, 2222, api.PROBE_TIMEOUT_SECONDS)]

        audits = _audit(test_db, hk.AUDIT_PROBED)
        assert len(audits) == 1
        assert audits[0].target_type == "ssh_host_key"
        assert audits[0].context["fingerprint"] == PK_A.fingerprint
        assert audits[0].context["result"] == "pending"
        assert audits[0].context["switch_id"] == sw.id

    def test_probe_matches_trusted(self, client, test_db, auth_headers, monkeypatch):
        sw = _add_switch(test_db)
        _trusted(test_db)
        _patch_probe(monkeypatch, PK_A)
        body = client.post(
            f"/switches/{sw.id}/ssh-host-key/probe", headers=auth_headers
        ).json()
        assert body["result"] == "matched"
        assert body["host_key"]["status"] == "trusted"
        assert body["host_key"]["pending"] is None

    def test_probe_changed(self, client, test_db, auth_headers, monkeypatch):
        sw = _add_switch(test_db)
        _trusted(test_db)
        _patch_probe(monkeypatch, PK_B)
        body = client.post(
            f"/switches/{sw.id}/ssh-host-key/probe", headers=auth_headers
        ).json()
        assert body["result"] == "pending"
        assert body["host_key"]["status"] == "changed"
        assert body["host_key"]["pending"]["reason"] == "changed"

    def test_probe_then_trust(self, client, test_db, auth_headers, monkeypatch):
        sw = _add_switch(test_db)
        _patch_probe(monkeypatch, PK_A)
        probe = client.post(
            f"/switches/{sw.id}/ssh-host-key/probe", headers=auth_headers
        ).json()
        key_id = probe["host_key"]["id"]
        resp = client.post(
            f"/ssh-host-keys/{key_id}/trust",
            json={"fingerprint_sha256": probe["fingerprint_sha256"]},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "trusted"

    def test_probe_dhcp_source(self, client, test_db, auth_headers, monkeypatch):
        src = _add_source(test_db, port=2200)
        calls = _patch_probe(monkeypatch, PK_A)
        resp = client.post(
            f"/dhcp/sources/{src.id}/ssh-host-key/probe", headers=auth_headers
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["host_key"]["port"] == 2200
        assert calls[0][:2] == ("10.40.0.1", 2200)
        audit = _audit(test_db, hk.AUDIT_PROBED)[0]
        assert audit.context["dhcp_source_id"] == src.id

    def test_probe_non_ssh_targets_422(
        self, client, test_db, auth_headers, no_real_probe
    ):
        sw = _add_switch(test_db, device_type="snmp")
        kea = _add_source(test_db, kind="kea", name="kea")
        assert (
            client.post(
                f"/switches/{sw.id}/ssh-host-key/probe", headers=auth_headers
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/dhcp/sources/{kea.id}/ssh-host-key/probe", headers=auth_headers
            ).status_code
            == 422
        )

    def test_probe_missing_target_404(self, client, auth_headers, no_real_probe):
        assert (
            client.post(
                "/switches/999/ssh-host-key/probe", headers=auth_headers
            ).status_code
            == 404
        )
        assert (
            client.post(
                "/dhcp/sources/999/ssh-host-key/probe", headers=auth_headers
            ).status_code
            == 404
        )

    @pytest.mark.parametrize(
        "error, status",
        [
            (socket.timeout("timed out"), 504),
            (TimeoutError(), 504),
            (paramiko.SSHException("No existing session"), 504),
            (ConnectionRefusedError(111, "Connection refused"), 502),
            (OSError(113, "No route to host"), 502),
            (paramiko.SSHException("Incompatible version (1.5 instead of 2.0)"), 502),
            (EOFError(), 502),
        ],
    )
    def test_probe_errors(
        self, client, test_db, auth_headers, monkeypatch, error, status
    ):
        sw = _add_switch(test_db)
        _patch_probe(monkeypatch, error)
        resp = client.post(
            f"/switches/{sw.id}/ssh-host-key/probe", headers=auth_headers
        )
        assert resp.status_code == status, resp.text
        assert SWITCH_IP in resp.json()["detail"]
        # A failed probe stores nothing and writes no audit row.
        test_db.expire_all()
        assert test_db.query(SshHostKey).count() == 0
        assert _audit(test_db, hk.AUDIT_PROBED) == []

    def test_banner_timeout_is_504(self, client, test_db, auth_headers, monkeypatch):
        sw = _add_switch(test_db)
        try:
            try:
                raise socket.timeout()
            except socket.timeout:
                raise paramiko.SSHException("Error reading SSH protocol banner")
        except paramiko.SSHException as exc:
            error = exc
        _patch_probe(monkeypatch, error)
        resp = client.post(
            f"/switches/{sw.id}/ssh-host-key/probe", headers=auth_headers
        )
        assert resp.status_code == 504


# ---------------------------------------------------------------------------
# 6. RBAC, CSRF and API token scope on the routes that change data
# ---------------------------------------------------------------------------


def _mutations(test_db) -> List[tuple]:
    """(method, url, json) for every route that changes data."""
    sw = _add_switch(test_db)
    src = _add_source(test_db)
    row = _changed(test_db)
    return [
        (
            "POST",
            f"/ssh-host-keys/{row.id}/trust",
            {"fingerprint_sha256": PK_B.fingerprint},
        ),
        ("DELETE", f"/ssh-host-keys/{row.id}", None),
        ("POST", f"/switches/{sw.id}/ssh-host-key/probe", None),
        ("POST", f"/dhcp/sources/{src.id}/ssh-host-key/probe", None),
    ]


class TestAccess:
    def test_viewer_and_operator_403(
        self, client, test_db, viewer_headers, operator_headers, no_real_probe
    ):
        for method, url, body in _mutations(test_db):
            for headers in (viewer_headers, operator_headers):
                resp = client.request(method, url, json=body, headers=headers)
                assert resp.status_code == 403, (method, url, resp.text)
                assert hk.PERMISSION_MANAGE in resp.json()["detail"]
        assert test_db.query(SshHostKey).count() == 1

    def test_custom_role_with_the_permission(
        self, client, test_db, custom_manager_headers, monkeypatch
    ):
        _patch_probe(monkeypatch, PK_B)
        mutations = _mutations(test_db)
        # Probe both, then trust and forget.
        for method, url, body in [
            mutations[2],
            mutations[3],
            mutations[0],
            mutations[1],
        ]:
            resp = client.request(
                method, url, json=body, headers=custom_manager_headers
            )
            assert resp.status_code in (200, 204), (method, url, resp.text)

    def test_csrf_required_for_cookie_sessions(
        self, client, test_db, admin_user, monkeypatch
    ):
        _patch_probe(monkeypatch, PK_B)
        jwt = _login(client, "test-admin", "admin-pw")
        client.cookies.clear()
        good = cookie_session(jwt)
        bad = {"Cookie": good["Cookie"]}  # no X-CSRF-Token header
        wrong = {**good, "X-CSRF-Token": "not-the-cookie"}
        mutations = _mutations(test_db)
        for method, url, body in mutations:
            for headers in (bad, wrong):
                resp = client.request(method, url, json=body, headers=headers)
                assert resp.status_code == 403, (method, url, resp.text)
        # With the matching header the switch probe passes.
        resp = client.post(mutations[2][1], headers=good)
        assert resp.status_code == 200, resp.text

    def test_read_token_refused_write_token_allowed(
        self, client, test_db, admin_user, monkeypatch
    ):
        _patch_probe(monkeypatch, PK_B)
        read = {"Authorization": f"Bearer {_store_token(test_db, admin_user, 'read')}"}
        write = {
            "Authorization": f"Bearer {_store_token(test_db, admin_user, 'write')}"
        }
        client.cookies.clear()
        mutations = _mutations(test_db)
        for method, url, body in mutations:
            resp = client.request(method, url, json=body, headers=read)
            assert resp.status_code == 403, (method, url, resp.text)
        # A read token may still read.
        assert client.get("/ssh-host-keys", headers=read).status_code == 200
        resp = client.request(
            "POST", mutations[0][1], json=mutations[0][2], headers=write
        )
        assert resp.status_code == 200, resp.text
        audit = _audit(test_db, hk.AUDIT_TRUSTED)[0]
        assert audit.api_token_id is not None


# ---------------------------------------------------------------------------
# 7. Switch list status and helpers
# ---------------------------------------------------------------------------


class TestSwitchListStatus:
    def test_status_on_switch_list(self, client, test_db, viewer_headers):
        a = _add_switch(test_db, name="a", ip_address="10.1.0.1")
        b = _add_switch(test_db, name="b", ip_address="10.1.0.2")
        c = _add_switch(test_db, name="c", ip_address="10.1.0.3")
        d = _add_switch(test_db, name="d", ip_address="10.1.0.4", device_type="snmp")
        e = _add_switch(test_db, name="e", ip_address="10.1.0.5", port=2222)
        _trusted(test_db, host="10.1.0.1")
        _changed(test_db, host="10.1.0.2")
        _trusted(test_db, host="10.1.0.5", port=22)  # other port: not this switch
        rows = client.get("/switches", headers=viewer_headers).json()
        status = {r["id"]: r["ssh_host_key_status"] for r in rows}
        assert status == {
            a.id: "trusted",
            b.id: "changed",
            c.id: "none",
            d.id: "not_applicable",
            e.id: "none",
        }

    def test_one_query_for_all_switches(self, test_db):
        from sqlalchemy import event

        switches = [
            _add_switch(test_db, name=f"s{i}", ip_address=f"10.2.0.{i}")
            for i in range(1, 6)
        ]
        statements: List[str] = []

        def _count(_conn, _cursor, statement, *_a: Any) -> None:
            if "ssh_host_keys" in statement:
                statements.append(statement)

        engine = test_db.get_bind()
        event.listen(engine, "before_cursor_execute", _count)
        try:
            api.statuses_for_switches(test_db, switches)
        finally:
            event.remove(engine, "before_cursor_execute", _count)
        assert len(statements) == 1

    @pytest.mark.parametrize(
        "device_type, expected",
        [
            (None, True),
            ("", True),
            ("cisco_ios", True),
            ("hp_comware", True),
            ("snmp", False),
            ("SNMPv3", False),
            ("snmp_mock", False),
            ("mock", False),
            ("cisco_mock", False),
        ],
    )
    def test_switch_uses_ssh(self, device_type, expected):
        assert api.switch_uses_ssh(device_type) is expected
