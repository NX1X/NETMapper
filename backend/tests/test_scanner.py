"""
Unit tests for scanner module

Tests the legacy HPE Comware scanner functionality including:
- Connection handling
- MAC address table parsing
- ARP table parsing
- MAC vendor lookup
- Complete scan workflow
"""

import pytest
from unittest.mock import MagicMock, patch
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException

from netmapper.scanner import LegacyComwareScanner, get_mac_vendor

# ============================================
# Scanner Initialization Tests
# ============================================


@pytest.mark.unit
class TestScannerInitialization:
    """Test scanner initialization and configuration"""

    def test_scanner_init_default_port(self):
        """Test scanner initialization with default SSH port"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        assert scanner.device_config["host"] == "192.168.1.1"
        assert scanner.device_config["username"] == "admin"
        assert scanner.device_config["password"] == "password"
        assert scanner.device_config["port"] == 22
        assert scanner.device_config["device_type"] == "hp_comware"
        assert scanner.connection is None

    def test_scanner_init_custom_port(self):
        """Test scanner initialization with custom SSH port"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password", port=2222
        )

        assert scanner.device_config["port"] == 2222

    def test_scanner_init_timeout_settings(self):
        """Test that proper timeout settings are configured"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        assert scanner.device_config["timeout"] == 30
        assert scanner.device_config["session_timeout"] == 60


# ============================================
# Connection Tests
# ============================================


@pytest.mark.unit
class TestScannerConnection:
    """Test scanner SSH connection handling"""

    @patch("netmapper.scanner.ConnectHandler")
    def test_connect_success(self, mock_connect_handler):
        """Test successful SSH connection"""
        mock_connection = MagicMock()
        mock_connect_handler.return_value = mock_connection

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        result = scanner.connect()

        assert result is True
        assert scanner.connection == mock_connection
        mock_connect_handler.assert_called_once()

    @patch("netmapper.scanner.ConnectHandler")
    def test_connect_timeout(self, mock_connect_handler):
        """Test connection timeout handling"""
        mock_connect_handler.side_effect = NetmikoTimeoutException("Connection timeout")

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        result = scanner.connect()

        assert result is False
        assert scanner.connection is None

    @patch("netmapper.scanner.ConnectHandler")
    def test_connect_auth_failure(self, mock_connect_handler):
        """Test authentication failure handling"""
        mock_connect_handler.side_effect = NetmikoAuthenticationException("Auth failed")

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="wrong_password"
        )

        result = scanner.connect()

        assert result is False
        assert scanner.connection is None

    @patch("netmapper.scanner.ConnectHandler")
    def test_connect_generic_exception(self, mock_connect_handler):
        """Test handling of unexpected connection errors"""
        mock_connect_handler.side_effect = Exception("Unexpected error")

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        result = scanner.connect()

        assert result is False

    def test_disconnect(self):
        """Test disconnect functionality"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        mock_connection = MagicMock()
        scanner.connection = mock_connection

        scanner.disconnect()

        mock_connection.disconnect.assert_called_once()

    def test_disconnect_no_connection(self):
        """Test disconnect when no connection exists"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        # Should not raise an exception
        scanner.disconnect()


# ============================================
# MAC Address Table Parsing Tests
# ============================================


@pytest.mark.unit
class TestMACTableParsing:
    """Test MAC address table parsing"""

    def test_parse_mac_table_valid_output(self, sample_mac_table_output):
        """Test parsing valid MAC address table output"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        devices = scanner._parse_mac_table(sample_mac_table_output)

        assert len(devices) == 4
        assert devices[0]["mac_address"] == "00:11:22:33:44:55"
        assert devices[0]["vlan"] == "1"
        assert devices[0]["port"] == "GE1/0/1"
        assert devices[0]["ip_address"] is None

        assert devices[2]["mac_address"] == "AA:BB:CC:DD:EE:FF"
        assert devices[2]["vlan"] == "10"
        assert devices[2]["port"] == "GE1/0/3"

    def test_parse_mac_table_empty_output(self):
        """Test parsing empty MAC table output"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        devices = scanner._parse_mac_table("")

        assert len(devices) == 0

    def test_parse_mac_table_no_matches(self):
        """Test parsing output with no valid MAC entries"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        output = """
        MAC Address      VLAN ID   State          Port/Nickname        Aging
        --- No entries found ---
        """

        devices = scanner._parse_mac_table(output)

        assert len(devices) == 0

    def test_parse_mac_table_mac_normalization(self):
        """Test that MAC addresses are normalized correctly"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        # Test with HP format (0011-2233-4455)
        output = "0011-2233-4455   1         Learned        GE1/0/1              Y"
        devices = scanner._parse_mac_table(output)

        assert len(devices) == 1
        assert devices[0]["mac_address"] == "00:11:22:33:44:55"


# ============================================
# ARP Table Parsing Tests
# ============================================


@pytest.mark.unit
class TestARPTableParsing:
    """Test ARP table parsing"""

    def test_parse_arp_table_valid_output(self, sample_arp_table_output):
        """Test parsing valid ARP table output"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        arp_entries = scanner._parse_arp_table(sample_arp_table_output)

        assert len(arp_entries) == 3
        assert arp_entries[0]["ip_address"] == "192.168.1.10"
        assert arp_entries[0]["mac_address"] == "00:11:22:33:44:55"

        assert arp_entries[1]["ip_address"] == "192.168.1.20"
        assert arp_entries[1]["mac_address"] == "00:11:22:33:44:66"

    def test_parse_arp_table_empty_output(self):
        """Test parsing empty ARP table output"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        arp_entries = scanner._parse_arp_table("")

        assert len(arp_entries) == 0

    def test_parse_arp_table_no_matches(self):
        """Test parsing output with no valid ARP entries"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        output = """
        IP Address      MAC Address     VLAN ID  Interface          Aging
        --- No entries found ---
        """

        arp_entries = scanner._parse_arp_table(output)

        assert len(arp_entries) == 0

    def test_parse_arp_table_mac_normalization(self):
        """Test that MAC addresses in ARP table are normalized"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        output = "192.168.1.10    aabb-ccdd-eeff  1        Vlan-interface1    20"
        arp_entries = scanner._parse_arp_table(output)

        assert len(arp_entries) == 1
        assert arp_entries[0]["mac_address"] == "AA:BB:CC:DD:EE:FF"


# ============================================
# MAC Vendor Lookup Tests
# ============================================


@pytest.mark.unit
class TestMACVendorLookup:
    """Test MAC vendor identification"""

    def test_get_mac_vendor_known_vendors(self):
        """Test vendor lookup for known OUIs"""
        assert get_mac_vendor("00:11:22:33:44:55") == "Cisco Systems"
        assert get_mac_vendor("00:1A:A0:11:22:33") == "Dell Inc."
        assert get_mac_vendor("00:50:56:aa:bb:cc") == "VMware"
        assert get_mac_vendor("08:00:27:11:22:33") == "Oracle VirtualBox"

    def test_get_mac_vendor_unknown(self):
        """Test vendor lookup for unknown OUI"""
        assert get_mac_vendor("FF:FF:FF:11:22:33") == "Unknown"

    def test_get_mac_vendor_case_insensitive(self):
        """Test that vendor lookup is case-insensitive"""
        assert get_mac_vendor("00:11:22:33:44:55") == "Cisco Systems"
        assert get_mac_vendor("00:11:22:aa:bb:cc") == "Cisco Systems"


# ============================================
# Scanner Data Retrieval Tests
# ============================================


@pytest.mark.unit
class TestScannerDataRetrieval:
    """Test scanner data retrieval methods"""

    @patch("netmapper.scanner.ConnectHandler")
    def test_get_mac_address_table_success(
        self, mock_connect_handler, sample_mac_table_output
    ):
        """Test successful MAC address table retrieval"""
        mock_connection = MagicMock()
        mock_connection.send_command_timing.return_value = sample_mac_table_output
        mock_connect_handler.return_value = mock_connection

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )
        scanner.connection = mock_connection

        devices = scanner.get_mac_address_table()

        assert len(devices) == 4
        mock_connection.send_command_timing.assert_any_call("screen-length disable")
        mock_connection.send_command_timing.assert_any_call(
            "display mac-address", delay_factor=2
        )

    def test_get_mac_address_table_no_connection(self):
        """Test MAC table retrieval without connection"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        devices = scanner.get_mac_address_table()

        assert len(devices) == 0

    @patch("netmapper.scanner.ConnectHandler")
    def test_get_mac_address_table_exception(self, mock_connect_handler):
        """Test MAC table retrieval with exception"""
        mock_connection = MagicMock()
        mock_connection.send_command_timing.side_effect = Exception("Command failed")

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )
        scanner.connection = mock_connection

        devices = scanner.get_mac_address_table()

        assert len(devices) == 0

    @patch("netmapper.scanner.ConnectHandler")
    def test_get_arp_table_success(self, mock_connect_handler, sample_arp_table_output):
        """Test successful ARP table retrieval"""
        mock_connection = MagicMock()
        mock_connection.send_command_timing.return_value = sample_arp_table_output
        mock_connect_handler.return_value = mock_connection

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )
        scanner.connection = mock_connection

        arp_entries = scanner.get_arp_table()

        assert len(arp_entries) == 3
        mock_connection.send_command_timing.assert_called_with(
            "display arp", delay_factor=2
        )

    def test_get_arp_table_no_connection(self):
        """Test ARP table retrieval without connection"""
        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        arp_entries = scanner.get_arp_table()

        assert len(arp_entries) == 0

    @patch("netmapper.scanner.ConnectHandler")
    def test_get_arp_table_exception(self, mock_connect_handler):
        """Test ARP table retrieval with exception"""
        mock_connection = MagicMock()
        mock_connection.send_command_timing.side_effect = Exception("Command failed")

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )
        scanner.connection = mock_connection

        arp_entries = scanner.get_arp_table()

        assert len(arp_entries) == 0


# ============================================
# Full Scan Workflow Tests
# ============================================


@pytest.mark.unit
class TestScanWorkflow:
    """Test complete scan workflow"""

    @patch("netmapper.scanner.ConnectHandler")
    def test_scan_success(
        self, mock_connect_handler, sample_mac_table_output, sample_arp_table_output
    ):
        """Test successful complete scan"""
        mock_connection = MagicMock()
        mock_connection.send_command_timing.side_effect = [
            sample_mac_table_output,  # First call for screen-length disable (returns output)
            sample_mac_table_output,  # MAC table
            sample_arp_table_output,  # ARP table
        ]
        mock_connect_handler.return_value = mock_connection

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        devices = scanner.scan()

        # Verify connection was established
        mock_connect_handler.assert_called_once()

        # Verify we got devices back
        assert len(devices) == 4

        # Verify IP correlation worked for first device
        assert devices[0]["mac_address"] == "00:11:22:33:44:55"
        assert devices[0]["ip_address"] == "192.168.1.10"

        # Verify second device has IP
        assert devices[1]["mac_address"] == "00:11:22:33:44:66"
        assert devices[1]["ip_address"] == "192.168.1.20"

        # Verify disconnect was called
        mock_connection.disconnect.assert_called_once()

    @patch("netmapper.scanner.ConnectHandler")
    def test_scan_connection_failure(self, mock_connect_handler):
        """Test scan when connection fails"""
        mock_connect_handler.side_effect = NetmikoTimeoutException("Connection timeout")

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        devices = scanner.scan()

        assert len(devices) == 0

    @patch("netmapper.scanner.ConnectHandler")
    def test_scan_disconnect_called_on_exception(self, mock_connect_handler):
        """Test that disconnect is called even when scan fails"""
        mock_connection = MagicMock()
        mock_connection.send_command_timing.side_effect = Exception("Scan failed")
        mock_connect_handler.return_value = mock_connection

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        try:
            scanner.scan()
        except Exception:
            pass

        # Disconnect should still be called
        mock_connection.disconnect.assert_called_once()

    @patch("netmapper.scanner.ConnectHandler")
    def test_scan_ip_correlation(self, mock_connect_handler):
        """Test that MAC addresses are correctly correlated with IP addresses"""
        mock_connection = MagicMock()

        mac_output = """
        0011-2233-4455   1         Learned        GE1/0/1              Y
        aabb-ccdd-eeff   1         Learned        GE1/0/2              Y
        """

        arp_output = """
        192.168.1.100    0011-2233-4455  1        Vlan-interface1    20
        """

        mock_connection.send_command_timing.side_effect = [
            mac_output,  # screen-length disable
            mac_output,  # MAC table
            arp_output,  # ARP table
        ]
        mock_connect_handler.return_value = mock_connection

        scanner = LegacyComwareScanner(
            host="192.168.1.1", username="admin", password="password"
        )

        devices = scanner.scan()

        # First device should have IP from ARP
        assert devices[0]["mac_address"] == "00:11:22:33:44:55"
        assert devices[0]["ip_address"] == "192.168.1.100"

        # Second device should not have IP (not in ARP table)
        assert devices[1]["mac_address"] == "AA:BB:CC:DD:EE:FF"
        assert devices[1]["ip_address"] is None
