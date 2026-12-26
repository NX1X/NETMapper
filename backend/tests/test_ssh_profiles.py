"""Per-switch SSH profile: strict, compat and telnet.

* The algorithm lists each profile passes to netmiko (and that the names
  match paramiko 5.1's own lists).
* Telnet device type mapping, kept in step with the vendor scanners.
* open_netmiko: profile applied in one place, negotiation errors get a
  hint to try compat.
* API: default, 422 for Telnet without a driver, port 23, audit rows.
"""

from __future__ import annotations

import importlib
from unittest.mock import MagicMock, patch

import paramiko
import pytest
from netmiko.exceptions import NetmikoTimeoutException
from netmiko.ssh_dispatcher import CLASS_MAPPER
from paramiko.ssh_exception import IncompatiblePeer

from netmapper import ssh_host_keys as hk
from netmapper import ssh_profiles as sp
from netmapper.exceptions import ScannerError, SshAlgorithmError

from tests.test_ssh_host_keys_wiring import VENDOR_SCANNERS

# ---------------------------------------------------------------------------
# Algorithm lists
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestStrictAlgorithms:
    def test_disabled_names_exist_in_paramiko(self):
        """A typo would disable nothing; every name must be paramiko's."""
        ciphers = set(paramiko.Transport._preferred_ciphers)
        macs = set(paramiko.Transport._preferred_macs)
        assert set(sp.STRICT_DISABLED_CIPHERS) <= ciphers
        assert set(sp.STRICT_DISABLED_MACS) <= macs

    def test_strict_leaves_only_ctr_gcm_and_sha2(self):
        disabled = sp.strict_disabled_algorithms()
        left_ciphers = [
            c
            for c in paramiko.Transport._preferred_ciphers
            if c not in disabled["ciphers"]
        ]
        left_macs = [
            m for m in paramiko.Transport._preferred_macs if m not in disabled["macs"]
        ]
        assert left_ciphers
        assert all("-ctr" in c or "-gcm" in c for c in left_ciphers), left_ciphers
        assert left_macs
        assert all(m.startswith("hmac-sha2-") for m in left_macs), left_macs

    def test_strict_removes_cbc_3des_md5_sha1(self):
        disabled = sp.strict_disabled_algorithms()
        assert set(disabled["ciphers"]) == {
            "aes128-cbc",
            "aes192-cbc",
            "aes256-cbc",
            "3des-cbc",
        }
        assert set(disabled["macs"]) == {
            "hmac-md5",
            "hmac-md5-96",
            "hmac-sha1",
            "hmac-sha1-96",
        }

    def test_apply_strict(self):
        params = {"device_type": "cisco_ios", "host": "10.0.0.1"}
        result = sp.apply_profile(params, "strict")
        assert result["disabled_algorithms"] == sp.strict_disabled_algorithms()
        assert "disabled_algorithms" not in params  # input not changed

    def test_apply_strict_merges_existing(self):
        params = {
            "device_type": "hp_comware",
            "disabled_algorithms": {"pubkeys": ["rsa-sha2-512"], "macs": ["x"]},
        }
        result = sp.apply_profile(params, None)  # None means strict
        assert result["disabled_algorithms"]["pubkeys"] == ["rsa-sha2-512"]
        assert result["disabled_algorithms"]["macs"][0] == "x"
        assert "hmac-md5" in result["disabled_algorithms"]["macs"]
        assert params["disabled_algorithms"]["macs"] == ["x"]

    def test_apply_compat_is_paramiko_default(self):
        params = {"device_type": "cisco_ios", "host": "10.0.0.1"}
        assert sp.apply_profile(params, "compat") == params

    def test_unknown_profile(self):
        with pytest.raises(ValueError):
            sp.normalize_profile("bogus")
        assert sp.normalize_profile("") == "default"
        assert sp.normalize_profile(None) == "default"
        assert sp.normalize_profile(" Compat ") == "compat"
        assert sp.normalize_profile("legacy") == "legacy"


# ---------------------------------------------------------------------------
# Telnet mapping
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestTelnetMapping:
    def test_mapping_targets_exist_in_netmiko(self):
        for telnet_type in sp.TELNET_DEVICE_TYPES.values():
            assert telnet_type in CLASS_MAPPER, telnet_type

    def test_apply_telnet(self):
        params = {
            "device_type": "hp_procurve",
            "disabled_algorithms": {"pubkeys": []},
        }
        result = sp.apply_profile(params, "telnet")
        assert result["device_type"] == "hp_procurve_telnet"
        assert "disabled_algorithms" not in result

    def test_apply_telnet_without_driver(self):
        with pytest.raises(ValueError):
            sp.apply_profile({"device_type": "dell_os10"}, "telnet")

    @pytest.mark.parametrize("module_name,class_name", VENDOR_SCANNERS)
    def test_scanner_matches_mapping(self, module_name, class_name):
        """Each vendor scanner's netmiko type + _telnet agrees with the table."""
        from netmapper.scanners.scanner_factory import ScannerFactory

        internal = next(
            key
            for key, cls in ScannerFactory._scanners.items()
            if cls.__name__ == class_name
        )
        module = importlib.import_module(module_name)
        conn = MagicMock()
        handler = MagicMock(return_value=conn)
        scanner = getattr(module, class_name)(
            host="10.0.0.1", username="u", password="p"
        )
        scanner.ssh_profile = "telnet"
        with patch.object(module, "ConnectHandler", handler):
            connected = scanner.connect()
        if sp.supports_telnet(internal):
            assert connected is True
            assert (
                handler.call_args.kwargs["device_type"]
                == sp.TELNET_DEVICE_TYPES[internal]
            )
        else:
            # No Telnet driver: the connection is never built.
            assert connected is False
            handler.assert_not_called()

    @pytest.mark.parametrize("module_name,class_name", VENDOR_SCANNERS)
    @pytest.mark.parametrize("profile", ["strict", "compat"])
    def test_scanner_passes_profile(self, module_name, class_name, profile):
        module = importlib.import_module(module_name)
        handler = MagicMock(return_value=MagicMock())
        scanner = getattr(module, class_name)(
            host="10.0.0.1", username="u", password="p"
        )
        scanner.ssh_profile = profile
        with patch.object(module, "ConnectHandler", handler):
            assert scanner.connect() is True
        disabled = handler.call_args.kwargs.get("disabled_algorithms") or {}
        if profile == "strict":
            assert "hmac-sha1" in disabled["macs"]
            assert "aes128-cbc" in disabled["ciphers"]
        else:
            assert "macs" not in disabled and "ciphers" not in disabled


@pytest.mark.unit
def test_factory_sets_profile():
    from netmapper.scanners.scanner_factory import ScannerFactory

    scanner = ScannerFactory.create(
        device_type="hp_procurve",
        host="10.0.0.1",
        username="u",
        password="p",
        ssh_profile="compat",
    )
    assert scanner.ssh_profile == "compat"
    default = ScannerFactory.create(
        device_type="snmp", host="10.0.0.1", username="u", password="p"
    )
    assert default.ssh_profile == "default"


@pytest.mark.unit
def test_telnet_switch_has_no_host_key():
    from netmapper import ssh_host_keys_api as api

    assert api.switch_uses_ssh("cisco_ios", "telnet") is False
    assert api.switch_uses_ssh("cisco_ios", "compat") is True
    assert api.switch_uses_ssh("cisco_ios") is True


# ---------------------------------------------------------------------------
# Negotiation errors
# ---------------------------------------------------------------------------


def _negotiation_failure() -> NetmikoTimeoutException:
    """What netmiko raises: its own exception wrapping IncompatiblePeer."""
    try:
        try:
            raise IncompatiblePeer("Incompatible ssh server (no acceptable macs)")
        except IncompatiblePeer as inner:
            raise NetmikoTimeoutException(
                f"A paramiko SSHException occurred during connection creation: {inner}"
            )
    except NetmikoTimeoutException as outer:
        return outer


def _failing_handler(exc: BaseException):
    conn = MagicMock()
    conn._open.side_effect = exc
    return MagicMock(return_value=conn)


@pytest.mark.unit
class TestNegotiationErrors:
    def test_detects_wrapped_incompatible_peer(self):
        assert sp.is_negotiation_error(_negotiation_failure())
        assert sp.is_negotiation_error(
            Exception("Incompatible ssh peer (no acceptable kex algorithm)")
        )
        assert not sp.is_negotiation_error(NetmikoTimeoutException("timed out"))

    def test_strict_hint_says_compat(self):
        handler = _failing_handler(_negotiation_failure())
        with pytest.raises(SshAlgorithmError) as info:
            hk.open_netmiko(handler, {"device_type": "cisco_ios", "host": "10.9.9.9"})
        assert "compat" in str(info.value)
        assert "10.9.9.9" in str(info.value)

    def test_compat_says_legacy(self):
        handler = _failing_handler(_negotiation_failure())
        with pytest.raises(SshAlgorithmError) as info:
            hk.open_netmiko(
                handler,
                {"device_type": "cisco_ios", "host": "10.9.9.9"},
                ssh_profile="compat",
            )
        assert "legacy" in str(info.value)
        assert "DSA" in str(info.value)

    def test_other_errors_unchanged(self):
        handler = _failing_handler(NetmikoTimeoutException("timed out"))
        with pytest.raises(NetmikoTimeoutException):
            hk.open_netmiko(handler, {"device_type": "cisco_ios", "host": "h"})

    @pytest.mark.parametrize("module_name,class_name", VENDOR_SCANNERS)
    def test_scan_error_text_names_compat(self, module_name, class_name):
        module = importlib.import_module(module_name)
        scanner = getattr(module, class_name)(
            host="10.0.0.1", username="u", password="p"
        )
        handler = _failing_handler(_negotiation_failure())
        with patch.object(module, "ConnectHandler", handler):
            with pytest.raises(ScannerError) as info:
                scanner.scan()
        assert isinstance(info.value, SshAlgorithmError)
        assert "compat" in str(info.value)


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------


def _payload(**overrides):
    payload = {
        "name": "sw",
        "ip_address": "10.20.0.1",
        "username": "admin",
        "password": "stored-pw",
        "device_type": "hp_procurve",
        "port": 22,
    }
    payload.update(overrides)
    return payload


def _profile_audits(test_db):
    from netmapper.database import AuditLog

    test_db.expire_all()
    return (
        test_db.query(AuditLog)
        .filter(AuditLog.action == "switch.ssh_profile_change")
        .all()
    )


@pytest.mark.integration
class TestSwitchApi:
    def test_default_follows_global(self, client, auth_headers, test_db):
        resp = client.post("/switches", json=_payload(), headers=auth_headers)
        assert resp.status_code == 200, resp.text
        assert resp.json()["ssh_profile"] == "default"
        assert resp.json()["ssh_profile_effective"] == "strict"
        assert _profile_audits(test_db) == []
        listed = client.get("/switches", headers=auth_headers).json()
        items = listed["items"] if isinstance(listed, dict) else listed
        assert items[0]["ssh_profile"] == "default"

    def test_unknown_profile_422(self, client, auth_headers):
        resp = client.post(
            "/switches", json=_payload(ssh_profile="bogus"), headers=auth_headers
        )
        assert resp.status_code == 422

    def test_create_compat_writes_audit(self, client, auth_headers, test_db):
        resp = client.post(
            "/switches", json=_payload(ssh_profile="compat"), headers=auth_headers
        )
        assert resp.status_code == 200, resp.text
        rows = _profile_audits(test_db)
        assert len(rows) == 1
        assert rows[0].context["old_ssh_profile"] is None
        assert rows[0].context["new_ssh_profile"] == "compat"

    def test_create_telnet_defaults_port_23(self, client, auth_headers):
        payload = _payload(ssh_profile="telnet")
        payload.pop("port")
        resp = client.post("/switches", json=payload, headers=auth_headers)
        assert resp.status_code == 200, resp.text
        assert resp.json()["port"] == 23
        assert resp.json()["ssh_profile"] == "telnet"

    def test_create_telnet_keeps_explicit_port(self, client, auth_headers):
        resp = client.post(
            "/switches",
            json=_payload(ssh_profile="telnet", port=2323),
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["port"] == 2323

    def test_create_telnet_without_driver_422(self, client, auth_headers):
        resp = client.post(
            "/switches",
            json=_payload(ssh_profile="telnet", device_type="dell_os10"),
            headers=auth_headers,
        )
        assert resp.status_code == 422
        assert "telnet" in resp.text.lower()

    def test_create_telnet_without_device_type_422(self, client, auth_headers):
        resp = client.post(
            "/switches",
            json=_payload(ssh_profile="telnet", device_type=None),
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_update_to_compat_writes_audit_with_old_and_new(
        self, client, auth_headers, test_db
    ):
        sid = client.post("/switches", json=_payload(), headers=auth_headers).json()[
            "id"
        ]
        resp = client.put(
            f"/switches/{sid}", json={"ssh_profile": "compat"}, headers=auth_headers
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["ssh_profile"] == "compat"
        rows = _profile_audits(test_db)
        assert len(rows) == 1
        assert str(rows[0].target_id) == str(sid)
        assert rows[0].context["old_ssh_profile"] == "default"
        assert rows[0].context["new_ssh_profile"] == "compat"

    def test_update_back_to_strict_no_profile_audit(
        self, client, auth_headers, test_db
    ):
        sid = client.post(
            "/switches", json=_payload(ssh_profile="compat"), headers=auth_headers
        ).json()["id"]
        resp = client.put(
            f"/switches/{sid}", json={"ssh_profile": "strict"}, headers=auth_headers
        )
        assert resp.status_code == 200, resp.text
        # Only the create row; going back to strict needs no extra row.
        assert len(_profile_audits(test_db)) == 1

    def test_update_to_telnet_moves_port_and_back(self, client, auth_headers, test_db):
        sid = client.post("/switches", json=_payload(), headers=auth_headers).json()[
            "id"
        ]
        resp = client.put(
            f"/switches/{sid}", json={"ssh_profile": "telnet"}, headers=auth_headers
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["port"] == 23
        rows = _profile_audits(test_db)
        assert rows[-1].context["new_ssh_profile"] == "telnet"
        resp = client.put(
            f"/switches/{sid}", json={"ssh_profile": "strict"}, headers=auth_headers
        )
        assert resp.json()["port"] == 22

    def test_update_to_telnet_without_driver_422(self, client, auth_headers):
        sid = client.post(
            "/switches", json=_payload(device_type="aruba_aoscx"), headers=auth_headers
        ).json()["id"]
        resp = client.put(
            f"/switches/{sid}", json={"ssh_profile": "telnet"}, headers=auth_headers
        )
        assert resp.status_code == 422

    def test_operator_to_telnet_needs_password(
        self, client, auth_headers, operator_headers, test_db
    ):
        sid = client.post("/switches", json=_payload(), headers=auth_headers).json()[
            "id"
        ]
        resp = client.put(
            f"/switches/{sid}", json={"ssh_profile": "telnet"}, headers=operator_headers
        )
        assert resp.status_code == 422, resp.text
        resp = client.put(
            f"/switches/{sid}",
            json={"ssh_profile": "telnet", "password": "fresh-pw"},
            headers=operator_headers,
        )
        assert resp.status_code == 200, resp.text

    def test_operator_may_set_compat(self, client, auth_headers, operator_headers):
        sid = client.post("/switches", json=_payload(), headers=auth_headers).json()[
            "id"
        ]
        resp = client.put(
            f"/switches/{sid}", json={"ssh_profile": "compat"}, headers=operator_headers
        )
        assert resp.status_code == 200, resp.text

    def test_viewer_cannot_change(self, client, auth_headers, viewer_headers):
        sid = client.post("/switches", json=_payload(), headers=auth_headers).json()[
            "id"
        ]
        resp = client.put(
            f"/switches/{sid}", json={"ssh_profile": "compat"}, headers=viewer_headers
        )
        assert resp.status_code == 403
