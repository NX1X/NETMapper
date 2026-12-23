"""Tests for ScannerFactory.auto_detect_device_type (B3).

Covers:
* Happy-path mapping: netmiko type identical to our internal key.
* Mapping table: netmiko's "juniper" -> our "juniper_junos".
* Mapping table: netmiko's "aruba_osswitch" -> our "aruba_aoscx".
* Netmiko type not in our registry -> None returned.
* SSH failure (NetmikoTimeoutException) -> None returned, no exception.
* POST /switches without device_type -> auto-detect called, 201 returned.
* POST /switches without device_type and auto-detect fails -> 400 returned.
"""

from __future__ import annotations

import pytest

from netmapper.scanners.scanner_factory import ScannerFactory

# ---------------------------------------------------------------- unit tests


@pytest.mark.unit
class TestAutoDetectDeviceType:
    """Unit tests for ScannerFactory.auto_detect_device_type."""

    def _patch_ssh_detect(self, mocker, autodetect_return):
        """Patch SSHDetect so no real SSH connection is made.

        ``autodetect_return`` is the value that ``SSHDetect().autodetect()``
        will return.
        """
        mock_detector = mocker.MagicMock()
        mock_detector.autodetect.return_value = autodetect_return
        mocker.patch(
            "netmapper.scanners.scanner_factory.GuardedSSHDetect",
            return_value=mock_detector,
        )
        return mock_detector

    def test_auto_detect_returns_internal_type(self, mocker):
        """When netmiko returns a type that is already our internal key, pass it through."""
        self._patch_ssh_detect(mocker, "cisco_ios")
        result = ScannerFactory.auto_detect_device_type(
            host="192.0.2.1", username="admin", password="pw"
        )
        assert result == "cisco_ios"

    def test_auto_detect_maps_juniper(self, mocker):
        """netmiko 'juniper' -> our 'juniper_junos'."""
        self._patch_ssh_detect(mocker, "juniper")
        result = ScannerFactory.auto_detect_device_type(
            host="192.0.2.1", username="admin", password="pw"
        )
        assert result == "juniper_junos"

    def test_auto_detect_maps_aruba_osswitch(self, mocker):
        """netmiko 'aruba_osswitch' -> our 'aruba_aoscx'."""
        self._patch_ssh_detect(mocker, "aruba_osswitch")
        result = ScannerFactory.auto_detect_device_type(
            host="192.0.2.1", username="admin", password="pw"
        )
        assert result == "aruba_aoscx"

    def test_auto_detect_maps_h3c_comware(self, mocker):
        """netmiko 'h3c_comware' -> our 'hp_comware'."""
        self._patch_ssh_detect(mocker, "h3c_comware")
        result = ScannerFactory.auto_detect_device_type(
            host="192.0.2.1", username="admin", password="pw"
        )
        assert result == "hp_comware"

    def test_auto_detect_unknown_returns_none(self, mocker):
        """When netmiko returns a type not in our registry, return None."""
        self._patch_ssh_detect(mocker, "something_weird")
        result = ScannerFactory.auto_detect_device_type(
            host="192.0.2.1", username="admin", password="pw"
        )
        assert result is None

    def test_auto_detect_netmiko_returns_none_gives_none(self, mocker):
        """When SSHDetect.autodetect() returns None (no match), return None."""
        self._patch_ssh_detect(mocker, None)
        result = ScannerFactory.auto_detect_device_type(
            host="192.0.2.1", username="admin", password="pw"
        )
        assert result is None

    def test_auto_detect_ssh_failure_returns_none(self, mocker):
        """NetmikoTimeoutException from SSHDetect constructor -> None, no raise."""
        from netmiko.exceptions import NetmikoTimeoutException

        mocker.patch(
            "netmapper.scanners.scanner_factory.GuardedSSHDetect",
            side_effect=NetmikoTimeoutException("timed out"),
        )
        result = ScannerFactory.auto_detect_device_type(
            host="192.0.2.1", username="admin", password="pw"
        )
        assert result is None

    def test_auto_detect_auth_failure_returns_none(self, mocker):
        """NetmikoAuthenticationException -> None, no raise."""
        from netmiko.exceptions import NetmikoAuthenticationException

        mocker.patch(
            "netmapper.scanners.scanner_factory.GuardedSSHDetect",
            side_effect=NetmikoAuthenticationException("bad credentials"),
        )
        result = ScannerFactory.auto_detect_device_type(
            host="192.0.2.1", username="admin", password="pw"
        )
        assert result is None

    def test_auto_detect_reraises_host_key_error(self, mocker):
        """A refused host key is not 'no match': the caller needs the code."""
        from netmapper.ssh_host_keys import HostKeyChangedError

        mocker.patch(
            "netmapper.scanners.scanner_factory.GuardedSSHDetect",
            side_effect=HostKeyChangedError(
                "changed", host="192.0.2.1", port=22, fingerprint="SHA256:x"
            ),
        )
        with pytest.raises(HostKeyChangedError) as info:
            ScannerFactory.auto_detect_device_type(
                host="192.0.2.1", username="admin", password="pw"
            )
        assert info.value.code == "ssh_host_key_changed"

    def test_auto_detect_generic_exception_returns_none(self, mocker):
        """Any unexpected exception is swallowed and None is returned."""
        mocker.patch(
            "netmapper.scanners.scanner_factory.GuardedSSHDetect",
            side_effect=RuntimeError("network unreachable"),
        )
        result = ScannerFactory.auto_detect_device_type(
            host="192.0.2.1", username="admin", password="pw"
        )
        assert result is None

    def test_auto_detect_nxos(self, mocker):
        """netmiko 'cisco_nxos' -> our 'cisco_nxos' (identity mapping)."""
        self._patch_ssh_detect(mocker, "cisco_nxos")
        result = ScannerFactory.auto_detect_device_type(
            host="192.0.2.1", username="admin", password="pw"
        )
        assert result == "cisco_nxos"

    def test_auto_detect_dell_os10(self, mocker):
        """netmiko 'dell_os10' -> our 'dell_os10' (identity mapping)."""
        self._patch_ssh_detect(mocker, "dell_os10")
        result = ScannerFactory.auto_detect_device_type(
            host="192.0.2.1", username="admin", password="pw"
        )
        assert result == "dell_os10"


# ---------------------------------------------------------------- endpoint tests


@pytest.mark.integration
class TestCreateSwitchAutoDetect:
    """Tests for POST /switches with auto-detect behaviour."""

    def _admin_token(self, client, test_db):
        """Create an admin user and return a valid bearer token."""
        from netmapper.database import User
        from netmapper.security import hash_password

        user = User(
            username="autoadmin",
            hashed_password=hash_password("Admin!Pass1"),
            role="admin",
            is_active=True,
            is_superuser=True,
            must_change_password=False,
        )
        test_db.add(user)
        test_db.commit()

        r = client.post(
            "/auth/login/json",
            json={"username": "autoadmin", "password": "Admin!Pass1"},
        )
        assert r.status_code == 200, r.text
        return r.json()["access_token"]

    def test_create_switch_with_auto_detect(self, client, test_db, mocker):
        """POST /switches without device_type -> auto-detect called, 201 returned."""
        mocker.patch(
            "netmapper.main.ScannerFactory.auto_detect_device_type",
            return_value="cisco_ios",
        )
        token = self._admin_token(client, test_db)

        r = client.post(
            "/switches",
            json={
                "name": "AutoSwitch",
                "ip_address": "10.255.0.1",
                "username": "admin",
                "password": "Secret1!",
                # device_type intentionally omitted
            },
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["device_type"] == "cisco_ios"

    def test_create_switch_auto_detect_failure_returns_400(
        self, client, test_db, mocker
    ):
        """POST /switches without device_type + auto-detect returns None -> 400."""
        mocker.patch(
            "netmapper.main.ScannerFactory.auto_detect_device_type",
            return_value=None,
        )
        token = self._admin_token(client, test_db)

        r = client.post(
            "/switches",
            json={
                "name": "AutoSwitch",
                "ip_address": "10.255.0.2",
                "username": "admin",
                "password": "Secret1!",
            },
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 400
        detail = r.json()["detail"]
        # detail is a dict with "message" and "supported_types"
        assert "supported_types" in detail
        assert len(detail["supported_types"]) > 0

    def test_explicit_device_type_not_overridden(self, client, test_db, mocker):
        """When device_type is supplied, auto-detect must NOT be called."""
        mock_detect = mocker.patch(
            "netmapper.main.ScannerFactory.auto_detect_device_type",
        )
        token = self._admin_token(client, test_db)

        r = client.post(
            "/switches",
            json={
                "name": "ManualSwitch",
                "ip_address": "10.255.0.3",
                "username": "admin",
                "password": "Secret1!",
                "device_type": "hp_comware",
            },
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200, r.text
        mock_detect.assert_not_called()
        assert r.json()["device_type"] == "hp_comware"
