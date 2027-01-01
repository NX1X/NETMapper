"""
Aruba AOS-CX Scanner Plugin

Scanner for Aruba AOS-CX switches (newer Aruba models).
Supports: CX 6xxx, 8xxx, 10xxx series
"""

import re
import logging
from typing import List, Dict
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException

from netmapper.exceptions import SshAlgorithmError
from netmapper.ssh_host_keys import HostKeyError, open_netmiko

from .base_scanner import BaseScanner
from .lldp_text import neighbors_from_blocks, parse_key_value_blocks, run_lldp_command

logger = logging.getLogger(__name__)

# ``show lldp neighbor-info detail`` keys (lower case) -> neighbour field.
# AOS-CX releases name the system fields "System-*" or "Chassis-*".
_LLDP_KEYS = {
    "port": "local_port",
    "neighbor chassis-id": "chassis_id",
    "neighbor port-id": "port_id",
    "neighbor port-desc": "port_descr",
    "neighbor system-name": "system_name",
    "neighbor chassis-name": "system_name",
    "neighbor system-description": "system_descr",
    "neighbor chassis-description": "system_descr",
    "neighbor management-address": "mgmt_address",
    "chassis capabilities enabled": "caps_enabled",
    "chassis capabilities available": "caps_supported",
    "neighbor entries": None,
    "neighbor entries deleted": None,
    "neighbor entries dropped": None,
    "neighbor entries aged-out": None,
    "neighbor port vlan id": None,
    "ttl": None,
}


class ArubaAOSCXScanner(BaseScanner):
    """
    Scanner plugin for Aruba AOS-CX switches.

    Supports newer Aruba CX series: 6xxx, 8xxx, 10xxx
    """

    def connect(self) -> bool:
        """
        Establish SSH connection to Aruba AOS-CX switch.

        Returns:
            True if connection successful, False otherwise
        """
        device_config = {
            "device_type": "aruba_osswitch",  # Use this for AOS-CX
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": 30,
            "session_timeout": 60,
        }

        try:
            logger.info(f"🔌 Connecting to Aruba AOS-CX switch at {self.host}...")
            self.connection = open_netmiko(
                ConnectHandler, device_config, ssh_profile=self.ssh_profile
            )

            # Disable paging for Aruba
            self.connection.send_command("no page")

            logger.info(f"✅ Connected to Aruba AOS-CX switch at {self.host}")
            return True

        except (HostKeyError, SshAlgorithmError):
            # Refused before login; the scan loop stores the code.
            raise
        except NetmikoTimeoutException:
            logger.error(f"❌ Connection timeout to {self.host}")
            return False
        except NetmikoAuthenticationException:
            logger.error(f"❌ Authentication failed for {self.host}")
            return False
        except Exception as e:
            logger.error(f"❌ Connection failed to {self.host}: {str(e)}")
            return False

    def disconnect(self) -> None:
        """Close SSH connection to Aruba switch."""
        if self.connection:
            try:
                self.connection.disconnect()
                logger.info(f"🔌 Disconnected from {self.host}")
            except Exception as e:
                logger.warning(f"⚠️ Error during disconnect: {str(e)}")

    def get_mac_address_table(self) -> List[Dict]:
        """
        Get MAC address table from Aruba AOS-CX switch.

        Returns:
            List of dictionaries with MAC address information
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching MAC address table...")

            # Aruba AOS-CX command
            output = self.connection.send_command("show mac-address-table")

            devices = self._parse_mac_table(output)
            logger.info(f"✅ Found {len(devices)} MAC addresses")
            return devices

        except Exception as e:
            logger.error(f"❌ Failed to get MAC table: {str(e)}")
            return []

    def get_arp_table(self) -> List[Dict]:
        """
        Get ARP table from Aruba AOS-CX switch.

        Returns:
            List of dictionaries with IP to MAC mappings
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching ARP table...")

            # Aruba AOS-CX command
            output = self.connection.send_command("show arp")

            arp_entries = self._parse_arp_table(output)
            logger.info(f"✅ Found {len(arp_entries)} ARP entries")
            return arp_entries

        except Exception as e:
            logger.error(f"❌ Failed to get ARP table: {str(e)}")
            return []

    def get_lldp_neighbors(self) -> List[Dict]:
        """LLDP neighbours from ``show lldp neighbor-info detail`` (one command)."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []
        try:
            output = run_lldp_command(self.connection, "show lldp neighbor-info detail")
            neighbors = self._parse_lldp_detail(output)
            logger.info(f"✅ Found {len(neighbors)} LLDP neighbours")
            return neighbors
        except Exception as e:  # noqa: BLE001 - neighbours are best-effort
            logger.error(f"❌ Failed to get LLDP neighbours: {str(e)}")
            return []

    def _parse_lldp_detail(self, output: str) -> List[Dict]:
        """Parse AOS-CX ``show lldp neighbor-info detail``.

        Sample (Aruba AOS-CX documentation format). One section per port;
        a port with several neighbours repeats the neighbour lines:

            Port                           : 1/1/1
            Neighbor Entries               : 1
            Neighbor System-Name           : sw-core
            Neighbor System-Description    : Aruba JL658A 6300M 24SR5 CL6 PoE 4SFP56 Swch FL.10.06.0001
            Neighbor Chassis-ID            : 88:3a:30:aa:bb:cc
            Neighbor Management-Address    : 10.0.0.2
            Chassis Capabilities Available : Bridge, Router
            Chassis Capabilities Enabled   : Bridge, Router
            Neighbor Port-ID               : 1/1/49
            Neighbor Port-Desc             : 1/1/49
            TTL                            : 120
            --------------------------------------------------------------

        The local port ("1/1/1") has the same form as in the MAC table.
        """
        blocks = parse_key_value_blocks(
            output,
            _LLDP_KEYS,
            record_keys=("chassis_id", "system_name", "port_id"),
            context_keys=("local_port",),
        )
        return neighbors_from_blocks(blocks)

    def get_device_info(self) -> Dict:
        """Hostname, product name and AOS-CX version from ``show system``."""
        return self._device_info_from(["show system"], self._parse_show_system)

    def _parse_show_system(self, output: str) -> Dict:
        """Parse AOS-CX ``show system``.

        Example lines:
            Hostname                    : cx-sw-01
            Product Name                : JL658A 6300M 24SR5 CL6 PoE 4SFP56 Swch
            ArubaOS-CX Version          : FL.10.06.0001
        """
        hostname = re.search(r"^\s*Hostname\s*:\s*(\S+)", output, re.MULTILINE)
        model = re.search(r"^\s*Product Name\s*:\s*(.+?)\s*$", output, re.MULTILINE)
        version = re.search(
            r"^\s*(?:ArubaOS-CX|AOS-CX) Version\s*:\s*(\S+)", output, re.MULTILINE
        )
        return {
            "hostname": hostname.group(1) if hostname else None,
            "model": model.group(1) if model else None,
            "version": version.group(1) if version else None,
        }

    def _parse_mac_table(self, output: str) -> List[Dict]:
        """
        Parse MAC address table output from Aruba AOS-CX.

        Example output:
        MAC age-time            : 300 seconds
        Number of MAC addresses : 5

        MAC Address          VLAN     Type                      Port
        ----------------------------------------------------------------------
        00:11:22:33:44:55    1        dynamic                   1/1/1
        aa:bb:cc:dd:ee:ff    1        dynamic                   1/1/2

        Args:
            output: Raw command output

        Returns:
            List of parsed MAC entries
        """
        devices = []

        # Aruba MAC format: 00:11:22:33:44:55
        mac_pattern = r"([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})\s+(\d+)\s+\S+\s+(\S+)"

        for line in output.split("\n"):
            # Skip header lines
            if any(
                skip in line.lower()
                for skip in ["mac address", "---", "vlan", "type", "port", "number of"]
            ):
                continue

            match = re.search(mac_pattern, line)
            if match:
                mac = match.group(1)
                vlan = match.group(2)
                port = match.group(3)

                # Normalize MAC address using base class method
                mac_standard = self.normalize_mac(mac)

                if mac_standard:
                    devices.append(
                        {
                            "mac_address": mac_standard,
                            "vlan": vlan,
                            "port": port,
                        }
                    )
                    logger.debug(
                        f"  📌 MAC: {mac_standard}, VLAN: {vlan}, Port: {port}"
                    )

        return devices

    def _parse_arp_table(self, output: str) -> List[Dict]:
        """
        Parse ARP table output from Aruba AOS-CX.

        Example output:
        IPv4 Address     MAC Address        VLAN Interface          Type    Age
        ------------------------------------------------------------------------------
        192.168.1.1      00:11:22:33:44:55  1    vlan1              dynamic 0
        192.168.1.10     aa:bb:cc:dd:ee:ff  1    vlan1              dynamic 73

        Args:
            output: Raw command output

        Returns:
            List of parsed ARP entries
        """
        arp_entries = []

        # Pattern to match ARP lines
        arp_pattern = r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})"

        for line in output.split("\n"):
            # Skip header lines
            if any(
                skip in line.lower()
                for skip in ["ipv4 address", "mac address", "---", "vlan", "interface"]
            ):
                continue

            match = re.search(arp_pattern, line)
            if match:
                ip = match.group(1)
                mac = match.group(2)

                # Normalize MAC address using base class method
                mac_standard = self.normalize_mac(mac)

                if mac_standard:
                    arp_entries.append(
                        {
                            "ip_address": ip,
                            "mac_address": mac_standard,
                        }
                    )
                    logger.debug(f"  📌 IP: {ip} -> MAC: {mac_standard}")

        return arp_entries

    def get_interface_details(self) -> Dict[str, Dict]:
        """Aruba AOS-CX: ``show interface brief``."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}
        try:
            logger.info("📡 Fetching interface details (Aruba AOS-CX)...")
            output = self.connection.send_command("show interface brief")
            interfaces = self._parse_interface_status(output)
            logger.info(f"✅ Found details for {len(interfaces)} interfaces")
            return interfaces
        except Exception as e:  # noqa: BLE001
            logger.error(f"❌ Failed to get interface details: {str(e)}")
            return {}

    def _parse_interface_status(self, output: str) -> Dict[str, Dict]:
        """Parse Aruba AOS-CX ``show interface brief``.

        AOS-CX leaves Reason blank when status=up, which shifts columns when
        whitespace-splitting. Anchor on the up/down token.

        Sample row (status=up, Reason empty):
            1/1/1   1            access  1GbT    yes      up                    1000          server-1
        """
        interfaces: Dict[str, Dict] = {}
        for raw in output.splitlines():
            line = raw.rstrip()
            if (
                not line
                or line.startswith("-")
                or line.lstrip().lower().startswith("port")
            ):
                continue
            tokens = line.split()
            if len(tokens) < 6:
                continue
            port = tokens[0]
            if "/" not in port:
                continue
            status_idx = None
            for i, tok in enumerate(tokens):
                if tok.lower() in ("up", "down"):
                    status_idx = i
                    break
            if status_idx is None:
                continue
            status = "up" if tokens[status_idx].lower() == "up" else "down"
            speed = "auto"
            description = None
            for tok in tokens[status_idx + 1 :]:
                if tok.isdigit() or tok == "auto":
                    speed = tok
                    break
            if len(tokens) > status_idx + 3:
                description = " ".join(tokens[status_idx + 3 :]) or None
            interfaces[port] = {
                "status": status,
                "speed": speed,
                "duplex": "full" if status == "up" else "auto",
                "description": description,
            }
        return interfaces
