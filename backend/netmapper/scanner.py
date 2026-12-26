"""
Legacy Network Scanner for HPE Comware Switches
Connects via SSH and retrieves MAC address and ARP tables

NOTE: This module is the legacy single-vendor scanner that predates the
``backend/scanners/`` plugin package. The product uses
``scanners.hp_comware.HPComwareScanner`` (registered in
``scanner_factory.py``); the only remaining live caller of this module is
``backend/tests/test_scanner.py``. New code should NOT import from here.

This module does not change ``paramiko.Transport._preferred_kex`` or
``_preferred_keys``. Those are CLASS attributes, so a change would leak
into every paramiko connection in the process, and modern devices (Nokia
SR Linux, modern Cisco/Juniper, Aruba CX) would reject a SHA1-only KEX
list with ``IncompatiblePeer: no acceptable kex algorithm``.

Old Comware images that only offer SHA1 key exchange, ``ssh-rsa`` (SHA1)
host keys or DSA keys are not supported over SSH today. paramiko 5.0
removed SHA1 key exchange and ``ssh-rsa`` SHA1, and paramiko 4.0 removed
DSA. netmiko's ``disabled_algorithms`` can only remove algorithms, not add
them back.
"""

import re
import logging
from typing import Any, List, Dict, Optional
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException

from netmapper.exceptions import SshAlgorithmError
from netmapper.ssh_host_keys import HostKeyError, open_netmiko

# Setup logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


class LegacyComwareScanner:
    """Legacy scanner for HPE Comware switches"""

    def __init__(self, host: str, username: str, password: str, port: int = 22):
        """
        Initialize scanner with switch credentials

        Args:
            host: IP address or hostname of switch
            username: SSH username
            password: SSH password
            port: SSH port (default 22)
        """
        self.device_config = {
            "device_type": "hp_comware",  # HPE Comware OS
            "host": host,
            "username": username,
            "password": password,
            "port": port,
            "timeout": 30,  # Connection timeout in seconds
            "session_timeout": 60,  # Command timeout in seconds
            "ssh_config_file": None,  # Don't use SSH config file
            "allow_agent": False,
            "use_keys": False,
            # open_netmiko adds the strict SSH profile's removals (CBC
            # ciphers, MD5/SHA1 MACs) to this dict. disabled_algorithms can
            # only remove algorithms; it cannot add legacy ones back (see
            # module docstring).
            "disabled_algorithms": {
                "pubkeys": [],
            },
            "conn_timeout": 30,
        }
        # See BaseScanner.__init__ for why this is Any and not BaseConnection.
        self.connection: Optional[Any] = None

    def connect(self) -> bool:
        """
        Establish SSH connection to switch

        Returns:
            True if connection successful, False otherwise
        """
        try:
            logger.info(f"🔌 Connecting to {self.device_config['host']}...")
            self.connection = open_netmiko(ConnectHandler, self.device_config)
            logger.info(f"✅ Connected successfully to {self.device_config['host']}")
            return True
        except (HostKeyError, SshAlgorithmError):
            # Refused before login: let the caller see the reason.
            raise
        except NetmikoTimeoutException:
            logger.error(f"❌ Connection timeout to {self.device_config['host']}")
            return False
        except NetmikoAuthenticationException:
            logger.error(f"❌ Authentication failed for {self.device_config['host']}")
            return False
        except Exception as e:
            logger.error(f"❌ Connection failed: {str(e)}")
            return False

    def disconnect(self):
        """Close SSH connection"""
        if self.connection:
            self.connection.disconnect()
            logger.info(f"🔌 Disconnected from {self.device_config['host']}")

    def get_mac_address_table(self) -> List[Dict]:
        """
        Get MAC address table from switch

        Returns:
            List of dictionaries with MAC address information
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching MAC address table...")
            # Disable paging for HP Comware switches
            self.connection.send_command_timing("screen-length disable")
            # Use send_command_timing instead of send_command to avoid pattern matching issues
            output = self.connection.send_command_timing(
                "display mac-address", delay_factor=2
            )
            logger.debug(f"Raw output:\n{output}")

            devices = self._parse_mac_table(output)
            logger.info(f"✅ Found {len(devices)} MAC addresses")
            return devices

        except Exception as e:
            logger.error(f"❌ Failed to get MAC table: {str(e)}")
            return []

    def get_arp_table(self) -> List[Dict]:
        """
        Get ARP table from switch

        Returns:
            List of dictionaries with IP to MAC mappings
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching ARP table...")
            # Use send_command_timing for consistency (ARP seems to work with either method)
            output = self.connection.send_command_timing("display arp", delay_factor=2)
            logger.debug(f"Raw output:\n{output}")

            arp_entries = self._parse_arp_table(output)
            logger.info(f"✅ Found {len(arp_entries)} ARP entries")
            return arp_entries

        except Exception as e:
            logger.error(f"❌ Failed to get ARP table: {str(e)}")
            return []

    def _parse_mac_table(self, output: str) -> List[Dict]:
        """
        Parse MAC address table output

        Example output from HPE Comware:
        MAC Address      VLAN ID   State          Port/Nickname        Aging
        0011-2233-4455   1         Learned        GE1/0/1              Y

        Args:
            output: Raw command output

        Returns:
            List of parsed MAC entries
        """
        devices = []

        # Pattern to match MAC address lines
        # HP format: 0011-2233-4455 or 00:11:22:33:44:55
        mac_pattern = (
            r"([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})\s+(\d+)\s+\S+\s+(\S+)"
        )

        for line in output.split("\n"):
            match = re.search(mac_pattern, line)
            if match:
                mac = match.group(1)
                vlan = match.group(2)
                port = match.group(3)

                # Normalize MAC address format (convert HP format to standard)
                # 0011-2233-4455 -> 00:11:22:33:44:55
                mac_normalized = mac.replace("-", "").upper()
                mac_standard = ":".join(
                    [mac_normalized[i : i + 2] for i in range(0, 12, 2)]
                )

                devices.append(
                    {
                        "mac_address": mac_standard,
                        "vlan": vlan,
                        "port": port,
                        "ip_address": None,  # Will be filled from ARP table
                    }
                )
                logger.debug(f"  📌 MAC: {mac_standard}, VLAN: {vlan}, Port: {port}")

        return devices

    def _parse_arp_table(self, output: str) -> List[Dict]:
        """
        Parse ARP table output

        Example output from HPE Comware:
        IP Address      MAC Address     VLAN ID  Interface          Aging
        192.168.1.10    0011-2233-4455  1        Vlan-interface1    20

        Args:
            output: Raw command output

        Returns:
            List of parsed ARP entries
        """
        arp_entries = []

        # Pattern to match ARP lines
        arp_pattern = (
            r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})"
        )

        for line in output.split("\n"):
            match = re.search(arp_pattern, line)
            if match:
                ip = match.group(1)
                mac = match.group(2)

                # Normalize MAC address
                mac_normalized = mac.replace("-", "").upper()
                mac_standard = ":".join(
                    [mac_normalized[i : i + 2] for i in range(0, 12, 2)]
                )

                arp_entries.append(
                    {
                        "ip_address": ip,
                        "mac_address": mac_standard,
                    }
                )
                logger.debug(f"  📌 IP: {ip} -> MAC: {mac_standard}")

        return arp_entries

    def scan(self) -> List[Dict]:
        """
        Perform complete scan: get MAC table and correlate with ARP table

        Returns:
            List of discovered devices with MAC, IP, VLAN, and port info
        """
        if not self.connect():
            return []

        try:
            # Get MAC address table
            mac_devices = self.get_mac_address_table()

            # Get ARP table
            arp_entries = self.get_arp_table()

            # Create IP to MAC mapping
            ip_mac_map = {
                entry["mac_address"]: entry["ip_address"] for entry in arp_entries
            }

            # Correlate MAC addresses with IP addresses
            for device in mac_devices:
                mac = device["mac_address"]
                if mac in ip_mac_map:
                    device["ip_address"] = ip_mac_map[mac]
                    logger.debug(f"  🔗 Linked {mac} to IP {device['ip_address']}")

            logger.info(f"✅ Scan complete! Found {len(mac_devices)} devices")
            return mac_devices

        finally:
            self.disconnect()


# ============================================
# Utility Functions
# ============================================


def get_mac_vendor(mac_address: str) -> Optional[str]:
    """
    Get vendor name from MAC address OUI (first 3 bytes)

    For MVP, we'll use a simple lookup. In production, use IEEE OUI database.

    Args:
        mac_address: MAC address in format AA:BB:CC:DD:EE:FF

    Returns:
        Vendor name or "Unknown"
    """
    # Extract OUI (first 3 bytes)
    oui = mac_address[:8].upper()  # Format: AA:BB:CC

    # Simple vendor mapping (expand this list as needed)
    vendor_map = {
        "00:11:22": "Cisco Systems",
        "00:1A:A0": "Dell Inc.",
        "00:50:56": "VMware",
        "08:00:27": "Oracle VirtualBox",
        "00:0C:29": "VMware",
        "00:1B:63": "Apple, Inc.",
        "00:25:90": "Hewlett Packard",
        "00:23:54": "HP",
        # Add more as you discover devices
    }

    return vendor_map.get(oui, "Unknown")


# ============================================
# Test Script
# ============================================

if __name__ == "__main__":
    """Test the scanner with your switch credentials"""

    print("=" * 60)
    print("Legacy Comware Scanner Test")
    print("=" * 60)

    # Replace these with your switch details
    SWITCH_IP = "192.168.1.1"  # Change this!
    SWITCH_USER = "admin"  # Change this!
    SWITCH_PASS = "password"  # Change this!

    scanner = LegacyComwareScanner(
        host=SWITCH_IP, username=SWITCH_USER, password=SWITCH_PASS
    )

    devices = scanner.scan()

    print("\n" + "=" * 60)
    print(f"Discovered Devices: {len(devices)}")
    print("=" * 60)

    for i, device in enumerate(devices, 1):
        print(f"\n{i}. Device:")
        print(f"   MAC: {device['mac_address']}")
        print(f"   IP:  {device.get('ip_address', 'N/A')}")
        print(f"   VLAN: {device['vlan']}")
        print(f"   Port: {device['port']}")
        print(f"   Vendor: {get_mac_vendor(device['mac_address'])}")
