"""SSH host key checks are wired into every SSH entry point.

* Every vendor scanner (and the legacy scanner.py) opens netmiko through
  ``open_netmiko`` and re-raises HostKeyError instead of returning False.
* The scan loop stores the error code on the switch and clears it on
  success.
* POST /switches auto-detect answers 409 with the code and fingerprints.
* The batch import reports the code on the row.
* The SSH DHCP providers raise ProviderError with the code, and the
  endpoints store it in ``dhcp_sources.last_error_code``.
"""

from __future__ import annotations

import importlib
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from netmapper import ssh_host_keys as hk
from netmapper.database import DhcpSource, Switch

VENDOR_SCANNERS = [
    ("netmapper.scanners.aruba_aos", "ArubaAOSScanner"),
    ("netmapper.scanners.aruba_aoscx", "ArubaAOSCXScanner"),
    ("netmapper.scanners.cisco_ios", "CiscoIOSScanner"),
    ("netmapper.scanners.cisco_nxos", "CiscoNXOSScanner"),
    ("netmapper.scanners.dell_os10", "DellOS10Scanner"),
    ("netmapper.scanners.extreme_exos", "ExtremeEXOSScanner"),
    ("netmapper.scanners.hp_comware", "HPComwareScanner"),
    ("netmapper.scanners.hp_procurve", "HPProcurveScanner"),
    ("netmapper.scanners.juniper_junos", "JuniperJunosScanner"),
    ("netmapper.scanners.nokia_srl", "NokiaSRLScanner"),
    ("netmapper.scanners.sonic", "SonicScanner"),
]


def _changed_error(host: str = "10.0.0.1") -> hk.HostKeyChangedError:
    return hk.HostKeyChangedError(
        "SSH host key changed. NETMapper did not log in.",
        host=host,
        port=22,
        key_type="ssh-ed25519",
        fingerprint="SHA256:new",
        trusted_fingerprint="SHA256:old",
    )


def _refusing_handler():
    """A ConnectHandler stand-in whose _open() is refused by the store."""
    conn = MagicMock()
    conn._open.side_effect = _changed_error()
    return MagicMock(return_value=conn), conn


# ---------------------------------------------------------------------------
# Scanners
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("module_name,class_name", VENDOR_SCANNERS)
class TestVendorScannersReraise:
    def test_connect_reraises(self, module_name, class_name):
        module = importlib.import_module(module_name)
        handler, conn = _refusing_handler()
        scanner = getattr(module, class_name)(
            host="10.0.0.1", username="u", password="p"
        )
        with patch.object(module, "ConnectHandler", handler):
            with pytest.raises(hk.HostKeyChangedError):
                scanner.connect()
        # Built through open_netmiko: no auto-connect, policy set, then _open.
        assert handler.call_args.kwargs["auto_connect"] is False
        assert isinstance(conn.key_policy, hk.DbHostKeyPolicy)
        conn._open.assert_called_once()

    def test_scan_reraises_with_code(self, module_name, class_name):
        module = importlib.import_module(module_name)
        handler, _conn = _refusing_handler()
        scanner = getattr(module, class_name)(
            host="10.0.0.1", username="u", password="p"
        )
        with patch.object(module, "ConnectHandler", handler):
            with pytest.raises(hk.HostKeyError) as info:
                scanner.scan()
        assert info.value.code == hk.CODE_CHANGED


@pytest.mark.unit
def test_every_registered_ssh_scanner_is_covered():
    """A new vendor scanner must be added to VENDOR_SCANNERS above."""
    from netmapper.scanners.scanner_factory import ScannerFactory

    covered = {cls for _mod, cls in VENDOR_SCANNERS}
    ssh_classes = {
        cls.__name__
        for cls in ScannerFactory._scanners.values()
        if cls.__module__.startswith("netmapper.scanners.")
        and "mock" not in cls.__module__
        and "snmp" not in cls.__module__
    }
    assert ssh_classes <= covered, ssh_classes - covered


@pytest.mark.unit
def test_legacy_scanner_reraises():
    from netmapper import scanner as legacy

    handler, _conn = _refusing_handler()
    scanner = legacy.LegacyComwareScanner(host="10.0.0.1", username="u", password="p")
    with patch.object(legacy, "ConnectHandler", handler):
        with pytest.raises(hk.HostKeyChangedError):
            scanner.connect()


# ---------------------------------------------------------------------------
# Scan loop and switch endpoints
# ---------------------------------------------------------------------------


def _add_switch(test_db, **kw) -> int:
    data = dict(
        name="sw-hostkey",
        ip_address="10.20.0.7",
        username="admin",
        password="pw",
        device_type="hp_comware",
        port=22,
    )
    data.update(kw)
    sw = Switch(**data)
    test_db.add(sw)
    test_db.commit()
    test_db.refresh(sw)
    return sw.id


def _get_switch(client, headers, switch_id):
    resp = client.get("/switches", headers=headers)
    assert resp.status_code == 200
    return next(r for r in resp.json() if r["id"] == switch_id)


@pytest.mark.integration
class TestScanLoop:
    def test_scan_stores_code_then_success_clears_it(
        self, client, test_db, auth_headers
    ):
        sw_id = _add_switch(test_db)
        with (
            patch("netmapper.main.ScannerFactory") as factory,
            patch("netmapper.main.SessionLocal", return_value=test_db),
        ):
            scanner = factory.create.return_value
            scanner.get_device_info.return_value = {}
            scanner.scan.side_effect = _changed_error("10.20.0.7")
            assert client.post("/scan", headers=auth_headers).status_code == 202

        row = _get_switch(client, auth_headers, sw_id)
        assert row["status"] == "offline"
        assert row["last_scan_error_code"] == "ssh_host_key_changed"
        assert "did not log in" in row["last_scan_error"]

        with (
            patch("netmapper.main.ScannerFactory") as factory,
            patch("netmapper.main.SessionLocal", return_value=test_db),
        ):
            scanner = factory.create.return_value
            scanner.get_device_info.return_value = {}
            scanner.scan.return_value = []
            scanner._last_neighbors = []
            assert client.post("/scan", headers=auth_headers).status_code == 202

        row = _get_switch(client, auth_headers, sw_id)
        assert row["last_scan_status"] == "success"
        assert row["last_scan_error_code"] is None

    def test_other_failures_have_no_code(self, client, test_db, auth_headers):
        sw_id = _add_switch(test_db)
        with (
            patch("netmapper.main.ScannerFactory") as factory,
            patch("netmapper.main.SessionLocal", return_value=test_db),
        ):
            scanner = factory.create.return_value
            scanner.get_device_info.return_value = {}
            scanner.scan.side_effect = RuntimeError("Authentication failed")
            client.post("/scan", headers=auth_headers)
        assert _get_switch(client, auth_headers, sw_id)["last_scan_error_code"] is None


@pytest.mark.integration
class TestScanStatus:
    """The scan's own status says when switches failed."""

    def _scan(self, client, test_db, auth_headers, scan_side_effect):
        with (
            patch("netmapper.main.ScannerFactory") as factory,
            patch("netmapper.main.SessionLocal", return_value=test_db),
        ):
            scanner = factory.create.return_value
            scanner.get_device_info.return_value = {}
            scanner.scan.side_effect = scan_side_effect
            scanner._last_neighbors = []
            resp = client.post("/scan", headers=auth_headers)
            assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]
        progress = client.get(f"/scans/{scan_id}", headers=auth_headers)
        assert progress.status_code == 200
        return progress.json()

    def test_only_switch_refused_is_a_failure(self, client, test_db, auth_headers):
        _add_switch(test_db)
        body = self._scan(client, test_db, auth_headers, _changed_error("10.20.0.7"))
        assert body["status"] == "failure"
        assert body["switches_done"] == body["switches_total"] == 1
        assert body["error_message"] == (
            "The scan failed for the only switch: sw-hostkey (ssh_host_key_changed)."
        )

    def test_some_switches_failed_is_a_success_that_names_them(
        self, client, test_db, auth_headers
    ):
        _add_switch(test_db)
        _add_switch(test_db, name="sw-ok", ip_address="10.20.0.8")
        body = self._scan(
            client, test_db, auth_headers, [_changed_error("10.20.0.7"), []]
        )
        assert body["status"] == "success"
        assert body["error_message"] == (
            "1 of 2 switches failed: sw-hostkey (ssh_host_key_changed)."
        )

    def test_no_failure_has_no_error_message(self, client, test_db, auth_headers):
        _add_switch(test_db)
        body = self._scan(client, test_db, auth_headers, [[]])
        assert body["status"] == "success"
        assert body["error_message"] is None


def test_scan_failure_message_caps_the_names():
    from netmapper.main import _scan_failure_message

    assert _scan_failure_message([], 3) is None
    names = [f"sw{i}" for i in range(12)]
    message = _scan_failure_message(names, 12)
    assert message.startswith("The scan failed for all 12 switches: sw0, ")
    assert message.endswith("sw9 and 2 more.")
    assert _scan_failure_message(["a"], 1) == "The scan failed for the only switch: a."


@pytest.mark.integration
class TestAddSwitchAutoDetect:
    def test_refused_key_returns_409_with_fingerprints(
        self, client, test_db, auth_headers
    ):
        with patch(
            "netmapper.main.ScannerFactory.auto_detect_device_type",
            side_effect=_changed_error("10.20.0.8"),
        ):
            resp = client.post(
                "/switches",
                json={
                    "name": "new-sw",
                    "ip_address": "10.20.0.8",
                    "username": "admin",
                    "password": "pw",
                },
                headers=auth_headers,
            )
        assert resp.status_code == 409, resp.text
        detail = resp.json()["detail"]
        assert detail["code"] == "ssh_host_key_changed"
        assert detail["fingerprint"] == "SHA256:new"
        assert detail["trusted_fingerprint"] == "SHA256:old"
        assert test_db.query(Switch).filter_by(ip_address="10.20.0.8").count() == 0


@pytest.mark.unit
def test_import_row_gets_code(test_db, mocker):
    from netmapper.switch_import import ImportAction, apply_import

    mocker.patch(
        "netmapper.switch_import.ScannerFactory.auto_detect_device_type",
        side_effect=_changed_error("10.30.0.1"),
    )
    row = {
        "name": "imp",
        "ip_address": "10.30.0.1",
        "username": "admin",
        "password": "pw",
    }
    summary = apply_import(test_db, [row], on_conflict="error", dry_run=False)
    assert summary.failed == 1
    assert summary.rows[0].action == ImportAction.ERROR
    assert summary.rows[0].error_code == "ssh_host_key_changed"


# ---------------------------------------------------------------------------
# DHCP providers
# ---------------------------------------------------------------------------

SSH_PROVIDERS = [
    ("netmapper.dhcp_providers.aruba_ssh", "ArubaSshProvider", None),
    ("netmapper.dhcp_providers.cisco_ssh", "CiscoSshProvider", None),
    ("netmapper.dhcp_providers.dhcpd", "DhcpdProvider", None),
    ("netmapper.dhcp_providers.mikrotik_ssh", "MikrotikSshProvider", None),
    ("netmapper.dhcp_providers.openwrt_ssh", "OpenWrtSshProvider", None),
    ("netmapper.dhcp_providers.windows_server", "WindowsServerProvider", "ssh"),
]


def _source(transport=None):
    return SimpleNamespace(
        hostname="10.40.0.1",
        port=22,
        username="u",
        password_enc="p",
        extra_json=None,
        transport=transport,
    )


@pytest.mark.unit
@pytest.mark.parametrize("module_name,class_name,transport", SSH_PROVIDERS)
class TestDhcpProviders:
    async def test_fetch_raises_provider_error_with_code(
        self, module_name, class_name, transport
    ):
        from netmapper.dhcp_providers import ProviderError

        module = importlib.import_module(module_name)
        provider = getattr(module, class_name)()
        with patch("paramiko.SSHClient") as mock_client:
            client = mock_client.return_value
            client.connect.side_effect = _changed_error("10.40.0.1")
            with pytest.raises(ProviderError) as info:
                await provider.fetch_leases(_source(transport))
        assert info.value.code == "ssh_host_key_changed"
        client.close.assert_called()
        policy = client.set_missing_host_key_policy.call_args.args[0]
        assert isinstance(policy, hk.DbHostKeyPolicy)
        assert (policy.host, policy.port) == ("10.40.0.1", 22)

    async def test_test_connection_carries_code(
        self, module_name, class_name, transport
    ):
        module = importlib.import_module(module_name)
        provider = getattr(module, class_name)()
        with patch("paramiko.SSHClient") as mock_client:
            mock_client.return_value.connect.side_effect = _changed_error()
            result = await provider.test_connection(_source(transport))
        assert result["ok"] is False
        assert result["code"] == "ssh_host_key_changed"


@pytest.mark.unit
def test_error_result_without_code_has_no_code_key():
    from netmapper.dhcp_providers.base import ProviderError, error_result

    assert error_result(ProviderError("boom")) == {"ok": False, "detail": "boom"}


@pytest.mark.integration
class TestDhcpEndpoints:
    def _add_source(self, test_db) -> int:
        src = DhcpSource(
            name="core-dhcp",
            kind="cisco_ssh",
            hostname="10.40.0.1",
            port=22,
            username="u",
            password_enc="p",
            is_active=True,
        )
        test_db.add(src)
        test_db.commit()
        return src.id

    def _get(self, client, headers, source_id):
        resp = client.get("/dhcp/sources", headers=headers)
        assert resp.status_code == 200, resp.text
        return next(r for r in resp.json() if r["id"] == source_id)

    def test_refresh_stores_code(self, client, test_db, auth_headers):
        source_id = self._add_source(test_db)
        with patch("paramiko.SSHClient") as mock_client:
            mock_client.return_value.connect.side_effect = _changed_error()
            resp = client.post(
                f"/dhcp/sources/{source_id}/refresh", headers=auth_headers
            )
        assert resp.status_code == 502
        row = self._get(client, auth_headers, source_id)
        assert row["last_error_code"] == "ssh_host_key_changed"

    def test_test_endpoint_stores_and_clears_code(self, client, test_db, auth_headers):
        source_id = self._add_source(test_db)
        with patch("paramiko.SSHClient") as mock_client:
            mock_client.return_value.connect.side_effect = _changed_error()
            resp = client.post(f"/dhcp/sources/{source_id}/test", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        assert resp.json()["code"] == "ssh_host_key_changed"
        assert self._get(client, auth_headers, source_id)["last_error_code"] == (
            "ssh_host_key_changed"
        )

        with patch("paramiko.SSHClient") as mock_client:
            stdout = MagicMock()
            stdout.channel.recv_exit_status.return_value = 0
            stdout.read.return_value = b""
            stderr = MagicMock()
            stderr.read.return_value = b""
            mock_client.return_value.exec_command.return_value = (
                MagicMock(),
                stdout,
                stderr,
            )
            resp = client.post(f"/dhcp/sources/{source_id}/test", headers=auth_headers)
        assert resp.json()["ok"] is True
        assert self._get(client, auth_headers, source_id)["last_error_code"] is None
